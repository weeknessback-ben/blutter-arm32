#pragma once
#include "Disassembler.h"

/*
 * Minimal 32-bit ARM AsmInstruction (armeabi-v7a, A32/ARM mode, fixed 4-byte).
 *
 * Blutter upstream only ships Disassembler_arm64.h (AArch64). This file provides the
 * AsmInstruction interface for TARGET_ARCH_ARM so the compiler is satisfied. It is used
 * with --no-analysis (code analysis is skipped), so only the accessor surface used by
 * AsmInstructions / AsmBlock / DartDumper needs to compile. Full semantic code-analysis
 * port (CodeAnalyzer_arm.cpp) is NOT implemented.
 *
 * capstone 32-bit types: cs_arm_op / arm_reg / arm_cc / ARM_INS_* / ARM_OP_*.
 */

constexpr arm_reg ToCapstoneReg(dart::Register r)
{
	// Dart arm32 Register enum: R0..R15 (R13=SP, R14=LR, R15=PC). Direct map to capstone.
	switch (r) {
#define REG_CASE(n) case dart::Register::R##n: return ARM_REG_R##n
		REG_CASE(0); REG_CASE(1); REG_CASE(2); REG_CASE(3); REG_CASE(4);
		REG_CASE(5); REG_CASE(6); REG_CASE(7); REG_CASE(8); REG_CASE(9);
		REG_CASE(10); REG_CASE(11); REG_CASE(12); REG_CASE(13); REG_CASE(14); REG_CASE(15);
#undef REG_CASE
	default:
		return ARM_REG_INVALID;
	}
}

constexpr arm_reg ToCapstoneReg(arm_reg r) { return r; }

constexpr dart::Register ToDartReg(arm_reg r)
{
	switch (r) {
#define REG_CASE(n) case ARM_REG_R##n: return dart::Register::R##n
		REG_CASE(0); REG_CASE(1); REG_CASE(2); REG_CASE(3); REG_CASE(4);
		REG_CASE(5); REG_CASE(6); REG_CASE(7); REG_CASE(8); REG_CASE(9);
		REG_CASE(10); REG_CASE(11); REG_CASE(12); REG_CASE(13); REG_CASE(14); REG_CASE(15);
#undef REG_CASE
	default:
		return dart::Register::kNoRegister;
	}
}

const char* GetCsRegisterName(arm_reg reg);

inline constexpr uint32_t GetCsRegSize(arm_reg reg){
	// 32-bit ARM: all core registers are 4 bytes; VFP/D (d0-d31) 8 bytes; S (s0-s31) 4 bytes.
	if (reg >= ARM_REG_D0 && reg <= ARM_REG_D31)
		return 8;
	return 4;
}

// Dart 32-bit ARM register assignments (vm/constants_arm.h):
//   PP = R5, THR = R10, SP = SPREG, FP = FPREG, TMP = IP (R12), ARGS_DESC_REG = R4.
constexpr arm_reg CSREG_DART_PP = ToCapstoneReg(dart::PP);
constexpr arm_reg CSREG_DART_THR = ToCapstoneReg(dart::THR);
constexpr arm_reg CSREG_DART_SP = ToCapstoneReg(dart::SPREG);
constexpr arm_reg CSREG_DART_FP = ToCapstoneReg(dart::FPREG);
constexpr arm_reg CSREG_DART_TMP = ToCapstoneReg(dart::TMP);
constexpr arm_reg CSREG_DART_ARGS_DESC = ToCapstoneReg(dart::ARGS_DESC_REG);
constexpr arm_reg CSREG_DART_LR = ARM_REG_LR;
constexpr arm_reg CSREG_DART_DISPATCH_TABLE = ToCapstoneReg(dart::DISPATCH_TABLE_REG);

// Stub A64::Register (ARM64 register wrapper) for 32-bit builds.
// CodeAnalyzer.h declares members / inline helpers typed A64::Register; provide a
// compatible 32-bit register wrapper so the (analysis-skipped) header still compiles.
namespace A64 {

class alignas(int32_t) Register {
public:
	enum Value : int32_t {
		R0 = 0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10, R11, R12, R13, R14, R15,
		kNumberOfRegisters = 16,
		kNoRegister = -1,
	};
	constexpr Register() : reg(kNoRegister) {}
	constexpr Register(Value reg) : reg(reg) {}
	constexpr Register(dart::Register r) : reg((Value)(int32_t)r) {}
	constexpr operator int() const { return reg; }
	constexpr Value value() const { return reg; }
	inline bool IsSet() const { return reg != kNoRegister; }
	inline bool IsDecimal() const { return false; }
	inline const char* Name() const {
		static const char* names[] = {
			"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
			"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
		};
		if (reg >= 0 && reg < 16)
			return names[reg];
		return "?";
	}
private:
	Value reg;
};

} // namespace A64

class AsmInstruction {
private:
	cs_insn* insn;
public:
	class Operands {
		cs_arm_op* operands;
	public:
		Operands(cs_arm_op* operands) : operands(operands) {}
		const cs_arm_op& operator[](size_t idx) const { return operands[idx]; }
		friend class AsmInstruction;
	} ops;

	AsmInstruction(cs_insn* insn) : insn(insn), ops(insn->detail->arm.operands) {}
	AsmInstruction& operator=(const AsmInstruction&) = default;
	AsmInstruction& operator++() { ++insn; ops = insn->detail->arm.operands; return *this; }
	AsmInstruction& operator--() { --insn; ops = insn->detail->arm.operands; return *this; }
	AsmInstruction& operator+=(int cnt) { insn += cnt; ops = insn->detail->arm.operands; return *this; }
	AsmInstruction Next() { return AsmInstruction(insn + 1); }
	AsmInstruction Prev() { return AsmInstruction(insn - 1); }

	AsmInstruction MoveTo(uint64_t addr) {
		// ARM (A32): fixed 4-byte instructions.
		const auto offset = (addr - insn->address) / 4;
		return AsmInstruction(insn + offset);
	}

	friend inline bool operator==(const AsmInstruction& lhs, const AsmInstruction& rhs) {
		return lhs.insn->size == rhs.insn->size && memcmp(lhs.insn->bytes, rhs.insn->bytes, lhs.insn->size) == 0;
	}

	// capstone5 encodes Thumb MOVW/MOVT as MOV combined with immediate.
	bool IsMovz() {
		return insn->id == ARM_INS_MOVW || (insn->id == ARM_INS_MOV && op_count() == 2 && ops[1].type == ARM_OP_IMM);
	}
	bool IsBranch(arm_cc cond = ARM_CC_INVALID) { return insn->id == ARM_INS_B && cc() == cond; }

	bool IsDartArrayLoad() const {
		if (writeback())
			return false;
		switch (insn->id) {
		case ARM_INS_LDR:
		case ARM_INS_LDRB:
			return true;
		}
		return false;
	}
	int GetLoadSize() {
		if (insn->id == ARM_INS_LDRB)
			return 1;
		return GetCsRegSize((arm_reg)ops[0].reg);
	}
	bool IsDartArrayStore() const {
		if (writeback())
			return false;
		switch (insn->id) {
		case ARM_INS_STR:
		case ARM_INS_STRB:
			return true;
		}
		return false;
	}
	int GetStoreSize() {
		if (insn->id == ARM_INS_STRB)
			return 1;
		return GetCsRegSize((arm_reg)ops[0].reg);
	}

	cs_insn* ptr() { return insn; }
	uint64_t address() const { return insn->address; }
	uint16_t size() const { return insn->size; }
	uint64_t NextAddress() const { return insn->address + insn->size; }
	unsigned int id() const { return insn->id; }
	arm_cc cc() const { return insn->detail->arm.cc; }
	bool writeback() const { return insn->detail->arm.writeback; }
	uint8_t op_count() const { return insn->detail->arm.op_count; }

	const char* mnemonic() const { return insn->mnemonic; }
	const char* op_str() const { return insn->op_str; }
};

struct AddrRange {
	uint64_t start{ 0 };
	uint64_t end{ 0 };

	AddrRange() = default;
	AddrRange(uint64_t start, uint64_t end) : start{ start }, end{ end } {}

	bool Has(uint64_t addr) const { return addr >= start && addr < end; }
};

class AsmIterator {
	cs_insn* insnStart;
	cs_insn* insnEnd;
	cs_insn* insn;
	cs_insn dummyInsnEnd;
public:
	AsmIterator(cs_insn* start, cs_insn* end) : insnStart(start), insnEnd(end), insn(insnStart) {
		dummyInsnEnd.id = 0;
		dummyInsnEnd.address = insnEnd->address + insnEnd->size;
		dummyInsnEnd.size = 0;
	}
	AsmIterator(AsmIterator& rhs, int64_t addr) : insnStart(rhs.insnStart), insnEnd(rhs.insnEnd) {
		const auto offset = (addr - rhs.insn->address) / 4;
		insn = rhs.insn + offset;
		dummyInsnEnd.id = 0;
		dummyInsnEnd.address = rhs.dummyInsnEnd.address;
		dummyInsnEnd.size = 0;
	}

	cs_insn* Current() { return insn; }
	void SetCurrent(cs_insn* ins) { insn = ins; }
	cs_insn* Next() { return operator++().insn; }
	AsmIterator& operator++() {
		ASSERT(insn != &dummyInsnEnd);
		if (insn == insnEnd) insn = &dummyInsnEnd;
		else ++insn;
		return *this;
	}
	AsmIterator& operator--() { --insn; return *this; }
	AddrRange Wrap(int64_t start) { return AddrRange(start, insn->address); }
	bool IsEnd() { return insn == &dummyInsnEnd; }

	bool IsMovz() const {
		return insn->id == ARM_INS_MOVW || (insn->id == ARM_INS_MOV && op_count() == 2 && ops(1).type == ARM_OP_IMM);
	}
	bool IsBranch(arm_cc cond = ARM_CC_INVALID) const { return insn->id == ARM_INS_B && cc() == cond; }
	bool IsDartArrayLoad() const {
		if (writeback()) return false;
		switch (insn->id) { case ARM_INS_LDR: case ARM_INS_LDRB: return true; }
		return false;
	}
	int GetLoadSize() const {
		if (insn->id == ARM_INS_LDRB) return 1;
		return GetCsRegSize((arm_reg)ops(0).reg);
	}
	bool IsDartArrayStore() const {
		if (writeback()) return false;
		switch (insn->id) { case ARM_INS_STR: case ARM_INS_STRB: return true; }
		return false;
	}
	int GetStoreSize() const {
		if (insn->id == ARM_INS_STRB) return 1;
		return GetCsRegSize((arm_reg)ops(0).reg);
	}

	uint64_t address() const { return insn->address; }
	uint16_t size() const { return insn->size; }
	uint64_t NextAddress() const { return insn->address + insn->size; }
	unsigned int id() const { return insn->id; }
	arm_cc cc() const { return insn->detail->arm.cc; }
	bool writeback() const { return insn->detail->arm.writeback; }
	cs_arm_op& ops(int i) const { return insn->detail->arm.operands[i]; }
	uint8_t op_count() const { return insn->detail->arm.op_count; }
};