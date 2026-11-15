#include "pch.h"
#include "ElfHelper.h"
PRAGMA_WARNING(push, 0)
#include <platform/elf.h>
#if defined(DART_TARGET_OS_MACOS)
#include <platform/mach_o.h>
#endif
PRAGMA_WARNING(pop)
#include <algorithm>
#include <stdexcept>
#if defined(_WIN32) || defined(WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
//#include <dlfcn.h>
#include <sys/mman.h>
#endif // #if defined(_WIN32) || defined(WIN32)

struct ElfIdent {
	uint8_t ei_magic[4];
	uint8_t ei_class;
	uint8_t ei_data;
	uint8_t ei_version;
	uint8_t ei_osabi;
	uint8_t ei_abiversion;
	uint8_t pad1[7];
};

using namespace dart::elf;

#ifdef _WIN32
static void* load_map_file(const char* path)
{
	HANDLE hFile = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (hFile == INVALID_HANDLE_VALUE) {
		printf("\nCannot find %s\n", path);
		return NULL;
	}

	// because Dart API requires only snapshot buffer addresses (no relative access across snapshot),
	//   so we can just mapping a whole file and find address of snapshots
	HANDLE hMapFile = CreateFileMapping(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
	if (hMapFile == INVALID_HANDLE_VALUE)
		return NULL;

	// need RW because dart initialization need writing data in BSS
	void* mem = MapViewOfFile(hMapFile, FILE_MAP_COPY, 0, 0, 0);
	CloseHandle(hMapFile);

	CloseHandle(hFile);
	return mem;
}
#else
static void* load_map_file(const char* path)
{
	// need RW because dart initialization need writing data in BSS
	int fd = open(path, O_RDONLY);
	struct stat st;

	fstat(fd, &st);
	void* mem = mmap(NULL, st.st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);

	close(fd);
	return mem;
}
#endif

LibAppInfo ElfHelper::findSnapshots(const uint8_t* elf)
{
	const auto* hdr = (const ElfHeader*)elf;
	if (hdr->section_table_entry_size != sizeof(SectionHeader))
		throw std::invalid_argument("ELF: Invalid section entry size");

	const auto* section = (SectionHeader*)(elf + hdr->section_table_offset);
	const auto sh_num = hdr->num_section_headers;

	// find .dynstr and .dynsym sections, so we can map the section names
	const char* dynstr = nullptr;
	const Symbol* dynsym = nullptr;
	const Symbol* dynsym_end = nullptr;
	for (uint16_t i = 0; i < sh_num; i++, section++) {
		if (section->type == SectionHeaderType::SHT_STRTAB && dynstr == nullptr) {
			// we want only .dynstr for .dynsym
			const char* strtab = (const char*)elf + section->file_offset;
			const char* last = strtab + section->file_size;
			const char* s_first = kVmSnapshotDataAsmSymbol;
			const char* s_last = s_first + strlen(kVmSnapshotDataAsmSymbol) + 1;
			//if (memmem(strtab, section->s_size, kVmSnapshotDataAsmSymbol, strlen(kVmSnapshotDataAsmSymbol))) {
			if (std::search(strtab, last, s_first, s_last) != last) {
				// found it
				dynstr = strtab;
			}
		}
		if (section->type == SectionHeaderType::SHT_DYNSYM) {
			if (section->entry_size != sizeof(Symbol))
				throw std::invalid_argument("ELF: Invalid DYNSYM entry size");
			dynsym = (Symbol*)(elf + section->file_offset);
			dynsym_end = (Symbol*)(elf + section->file_offset + section->file_size);
		}
		if (dynsym != nullptr && dynstr != nullptr)
			break;
	}

	// find the required symbol addresses
	const uint8_t* vm_snapshot_data = nullptr;
	const uint8_t* vm_snapshot_instructions = nullptr;
	const uint8_t* isolate_snapshot_data = nullptr;
	const uint8_t* isolate_snapshot_instructions = nullptr;
	for (; dynsym < dynsym_end; dynsym++) {
		if (dynsym->info == 0)
			continue;

		const char* name = dynstr + dynsym->name;
		// Note: sym_size is no needed for dart VM (its blob contains size)
		if (strcmp(name, kVmSnapshotDataAsmSymbol) == 0) {
			vm_snapshot_data = elf + dynsym->value;
		}
		else if (strcmp(name, kVmSnapshotInstructionsAsmSymbol) == 0) {
			vm_snapshot_instructions = elf + dynsym->value;
		}
		else if (strcmp(name, kIsolateSnapshotDataAsmSymbol) == 0) {
			isolate_snapshot_data = elf + dynsym->value;
		}
		else if (strcmp(name, kIsolateSnapshotInstructionsAsmSymbol) == 0) {
			isolate_snapshot_instructions = elf + dynsym->value;
		}
	}

	if (vm_snapshot_data == nullptr)
		throw std::invalid_argument("ELF: Cannot find Dart VM Snapshot Data");
	if (vm_snapshot_instructions == nullptr)
		throw std::invalid_argument("ELF: Cannot find Dart VM Snapshot Instructions");
	if (isolate_snapshot_data == nullptr)
		throw std::invalid_argument("ELF: Cannot find Dart Isolate Snapshot Data");
	if (isolate_snapshot_instructions == nullptr)
		throw std::invalid_argument("ELF: Cannot find Dart Isolate Snapshot Instructions");

	return LibAppInfo{
		.lib = elf,
		.vm_snapshot_data = vm_snapshot_data,
		.vm_snapshot_instructions = vm_snapshot_instructions,
		.isolate_snapshot_data = isolate_snapshot_data,
		.isolate_snapshot_instructions = isolate_snapshot_instructions,
	};
}

#if defined(DART_TARGET_OS_MACOS)
// quick and dirty parsing of Mach-O (64-bit) to get the Dart AOT snapshot symbol addresses.
// Mirrors the logic in runtime/bin/macho_loader.cc (LoadedMachODylib::ResolveSymbols) but only
// translates each symbol's vmaddr to a file offset via the segment table instead of actually
// mapping the image into virtual memory, since we only need to read the data, not execute it.
static LibAppInfo findSnapshotsMachO(const uint8_t* macho)
{
	const auto* header = (const dart::mach_o::mach_header_64*)macho;

	const uint8_t* cmd = macho + sizeof(dart::mach_o::mach_header_64);
	const uint8_t* cmd_end = cmd + header->sizeofcmds;

	struct SegRange { uint64_t vmaddr; uint64_t filesize; uint64_t fileoff; };
	std::vector<SegRange> segments;
	const dart::mach_o::symtab_command* symtab = nullptr;

	while (cmd < cmd_end) {
		const auto* lc = (const dart::mach_o::load_command*)cmd;
		if (lc->cmd == dart::mach_o::LC_SEGMENT_64) {
			const auto* seg = (const dart::mach_o::segment_command_64*)lc;
			segments.push_back({ seg->vmaddr, seg->filesize, seg->fileoff });
		}
		else if (lc->cmd == dart::mach_o::LC_SYMTAB) {
			symtab = (const dart::mach_o::symtab_command*)lc;
		}
		cmd += lc->cmdsize;
	}

	if (symtab == nullptr)
		throw std::invalid_argument("Mach-O: Cannot find symbol table (LC_SYMTAB)");

	auto vmaddrToPtr = [&](uint64_t vmaddr) -> const uint8_t* {
		for (const auto& seg : segments) {
			if (vmaddr >= seg.vmaddr && vmaddr < seg.vmaddr + seg.filesize)
				return macho + seg.fileoff + (vmaddr - seg.vmaddr);
		}
		return nullptr;
	};

	const char* strtab = (const char*)(macho + symtab->stroff);
	const auto* syms = (const dart::mach_o::nlist*)(macho + symtab->symoff);

	const uint8_t* vm_snapshot_data = nullptr;
	const uint8_t* vm_snapshot_instructions = nullptr;
	const uint8_t* isolate_snapshot_data = nullptr;
	const uint8_t* isolate_snapshot_instructions = nullptr;

	for (uint32_t i = 0; i < symtab->nsyms; i++) {
		const auto& sym = syms[i];
		if (sym.n_idx == 0)
			continue;
		const char* name = strtab + sym.n_idx;
		if (strcmp(name, kVmSnapshotDataAsmSymbol) == 0)
			vm_snapshot_data = vmaddrToPtr(sym.n_value);
		else if (strcmp(name, kVmSnapshotInstructionsAsmSymbol) == 0)
			vm_snapshot_instructions = vmaddrToPtr(sym.n_value);
		else if (strcmp(name, kIsolateSnapshotDataAsmSymbol) == 0)
			isolate_snapshot_data = vmaddrToPtr(sym.n_value);
		else if (strcmp(name, kIsolateSnapshotInstructionsAsmSymbol) == 0)
			isolate_snapshot_instructions = vmaddrToPtr(sym.n_value);
	}

	if (vm_snapshot_data == nullptr)
		throw std::invalid_argument("Mach-O: Cannot find Dart VM Snapshot Data");
	if (vm_snapshot_instructions == nullptr)
		throw std::invalid_argument("Mach-O: Cannot find Dart VM Snapshot Instructions");
	if (isolate_snapshot_data == nullptr)
		throw std::invalid_argument("Mach-O: Cannot find Dart Isolate Snapshot Data");
	if (isolate_snapshot_instructions == nullptr)
		throw std::invalid_argument("Mach-O: Cannot find Dart Isolate Snapshot Instructions");

	return LibAppInfo{
		.lib = macho,
		.vm_snapshot_data = vm_snapshot_data,
		.vm_snapshot_instructions = vm_snapshot_instructions,
		.isolate_snapshot_data = isolate_snapshot_data,
		.isolate_snapshot_instructions = isolate_snapshot_instructions,
	};
}
#endif // defined(DART_TARGET_OS_MACOS)

LibAppInfo ElfHelper::MapLibAppSo(const char* path)
{
	void* lib = load_map_file(path);
	// quick and dirty parsing ELF to get symbol addresses
	uint8_t* elf = (uint8_t*)(lib);
#if defined(DART_TARGET_OS_MACOS)
	// Note: only new dart version getting snapshots from load command
	// <=2.17, use EXPORT name
	// <= v2.18,  load from sub SEGMENT_64, named "__CUSTOM" and section named "__dart_app_snap"
	// >= 2.19, LC_NOTE command is used
	const auto* header = (const dart::mach_o::mach_header_64*)lib;
	switch (header->magic) {
	case dart::mach_o::MH_MAGIC:
	case dart::mach_o::MH_CIGAM:
		throw std::invalid_argument("Mach-O: Support only 64 bits");
	case dart::mach_o::MH_CIGAM_64:
		throw std::invalid_argument("Mach-O: Expected a host endian header");
	case dart::mach_o::MH_MAGIC_64:
		return findSnapshotsMachO(elf);
	default:
		throw std::invalid_argument("Mach-O: Invalid magic header");
	}
#else
	const auto* hdr = (ElfHeader*)elf;
	const auto* ident = (ElfIdent*)hdr->ident;
	if (memcmp(ident->ei_magic, "\x7f" "ELF", 4) != 0)
		throw std::invalid_argument("ELF: Invalid magic header"); // need ELF file
	if (ident->ei_data != 1)
		throw std::invalid_argument("ELF: Support only little endian"); // expect little-endian

#if defined(TARGET_ARCH_IS_32_BIT)
	if (ident->ei_class != ELFCLASS32) { // 1 is 32 bits, 2 is 64 bits
		throw std::invalid_argument("ELF: Support only 32 bits");
	}
#else
	if (ident->ei_class != ELFCLASS64) { // 1 is 32 bits, 2 is 64 bits
		throw std::invalid_argument("ELF: Support only 64 bits"); // support only 64 bits
	}
#endif
	// expected e_machine
	//   3: x86, 0x28: ARM
	//   0x3e: x86-64, 0xB7: Aarch64
	// EM_386, EM_ARM, EM_X86_64, EM_AARCH64
	//hdr->e_machine;
#endif

	return findSnapshots(elf);
}
