# B(l)utter
Flutter Mobile Application Reverse Engineering Tool by Compiling Dart AOT Runtime

This fork also supports Android **32-bit armeabi-v7a** libapp.so (in addition to upstream arm64) — see [32-bit ARM support](#32-bit-arm-armeabi-v7a-support).
Also the application is currently work only against recent Dart versions.

For high priority missing features, see [TODO](#todo)


## Environment Setup
This application uses C++20 Formatting library. It requires very recent C++ compiler such as g++>=13, Clang>=16.

I recommend using Linux OS (only tested on Deiban sid/trixie) because it is easy to setup.

### Debian Unstable (gcc 13)
**_NOTE:_**
Use ONLY Debian/Ubuntu version that provides gcc>=13 from its own main repository.
Using ported gcc to old Debian/Ubuntu version does not work.

- Install build tools and depenencies
```
apt install python3-pyelftools python3-requests git cmake ninja-build \
    build-essential pkg-config libicu-dev libcapstone-dev
```

### Windows
- Install git and python 3
- Install latest Visual Studio with "Desktop development with C++" and "C++ CMake tools"
- Install required libraries (libcapstone and libicu4c)
```
python scripts\init_env_win.py
```
- Start "x64 Native Tools Command Prompt"

### macOS Sequoia
- Install XCode
- Install required tools
```
brew install cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

### macOS Ventura and Sonoma (clang 16)
- Install XCode
- Install clang 16 and required tools
```
brew install llvm@16 cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

## Usage
Extract "lib" directory from apk file
```
python3 blutter.py path/to/app/lib/arm64-v8a out_dir
```
The blutter.py will automatically detect the Dart version from the flutter engine and call executable of blutter to get the information from libapp.so.

If the blutter executable for required Dart version does not exists, the script will automatically checkout Dart source code and compiling it.

## Update
You can use ```git pull``` to update and run blutter.py with ```--rebuild``` option to force rebuild the executable
```
python3 blutter.py path/to/app/lib/arm64-v8a out_dir --rebuild
```

## Output files
- **asm/\*** libapp assemblies with symbols
- **blutter_frida.js** the frida script template for the target application
- **objs.txt** complete (nested) dump of Object from Object Pool
- **pp.txt** all Dart objects in Object Pool


## Directories
- **bin** contains blutter executables for each Dart version in "blutter_dartvm\<ver\>\_\<os\>\_\<arch\>" format
- **blutter** contains source code. need building against Dart VM library
- **build** contains building projects which can be deleted after finishing the build process
- **dartsdk** contains checkout of Dart Runtime which can be deleted after finishing the build process
- **external** contains 3rd party libraries for Windows only
- **packages** contains the static libraries of Dart Runtime
- **scripts** contains python scripts for getting/building Dart


## Generating Visual Studio Solution for Development
I use Visual Studio to delevlop Blutter on Windows. ```--vs-sln``` options can be used to generate a Visual Studio solution.
```
python blutter.py path\to\lib\arm64-v8a build\vs --vs-sln
```

## TODO
- More code analysis
  - Function arguments and return type
  - Some psuedo code for code pattern
- Generate better Frida script
  - More internal classes
  - Object modification
- Obfuscated app (still missing many functions)
- Reading iOS binary
- Input as apk or ipa


## 32-bit ARM (armeabi-v7a) support

This fork adds reverse-engineering of **32-bit ARM (armeabi-v7a)** Flutter apps, in addition to
upstream's arm64-only support.

A 32-bit Dart AOT snapshot stores canonical strings/symbols as **in-place read-only image objects**
laid out with the target's 4-byte word size. A 64-bit host misreads them (crash while loading the VM
snapshot), so blutter + the Dart VM must be built as a **32-bit host**. Dart's generated ARM code is
**A32 (ARM mode, fixed 4-byte, `kInstrSize=4`), not Thumb-2**, and 32-bit uses **uncompressed pointers**.

### Building for 32-bit (i386 container — recommended)
The Dart VM build script requires a 64-bit toolchain for arm64 targets but a **32-bit** toolchain for
the arm target. The simplest approach is a disposable native i386 container (your host stays untouched):

```
docker run -d --name blutter32 --platform linux/386 \
  -v "$PWD":"$PWD" -w "$PWD" i386/debian:trixie sleep infinity
docker exec blutter32 sh -c 'apt-get update && apt-get install -y --no-install-recommends \
  build-essential cmake ninja-build pkg-config libicu-dev libcapstone-dev python3 git ca-certificates'
```
(capstone >= 5 and a C++20 compiler such as the gcc 14 in `i386/debian:trixie` are required.)

### Usage (32-bit)
An armeabi-v7a APK ships only `lib/armeabi-v7a/`. Extract `libapp.so` (+ `libflutter.so`) and run
blutter **inside the 32-bit container**:
```
# directory containing libapp.so and libflutter.so:
docker exec blutter32 python3 /abs/path/blutter.py /abs/path/libs/lib/armeabi-v7a out_dir
# or point straight at libapp.so with an explicit Dart version (no libflutter needed):
docker exec blutter32 python3 /abs/path/blutter.py /abs/path/libapp.so out_dir --dart-version 3.7.2_android_arm
```
The Dart VM is cross-targeted with `TARGET_ARCH_ARM` while the host is `HOST_ARCH_IA32`, so host and
target word sizes match (4 bytes).

### Decompiler coverage (32-bit)
A32 disassembly plus IL lifting are implemented. Ported IL handlers: `EnterFrame`, `LeaveFrame`,
`AllocateStack`, `CheckStackOverflow`, `Return`, `Call` (bl / tail-b), **GDT dispatch-table call**,
**object-pool loads** (strings / types / fields / constants shown inline), `LoadClassId`,
**field load/store**, **write barrier** (the conditional-`blne` A32 form, with optional branch-if-Smi
prefix), **inline object allocation** (`TryAllocateObject`), **static-field load/store** (via
`Thread::field_table_values`), **branch-if-Smi**, **`BoxInt64`** (the lo/hi register-pair tag +
Mint-allocation form, including the frameless `EnterDartFrame`-wrapped slow path), **`BoxInteger32`**
(the single-register int32/uint32 box — SDK-derived, absent from the bina sample so unexercised there)
and **integer unbox from box-or-Smi** (`asr`/`asrs`/`blo`/Mint load), register move,
immediate (`movw`/`movt`/`mov`/`mvn`).
Any instruction not yet lifted falls back to raw A32 disassembly (still fully readable). The object
pool, class/library structure, `objs.txt`, `pp.txt`, assemblies, and the Frida template are produced
as for arm64.

### Notes / roadmap
- `blutter_frida.js` is emitted with arm64 defaults in its object-dumper header
  (`PointerCompressedEnabled=true`, `HeapAddressReg='x28'`). For a 32-bit target, set
  `PointerCompressedEnabled=false` (and the ARM heap register) before using `getTaggedObjectValue`;
  plain `Interceptor.attach(libapp.add(<offset>), ...)` hooks work as-is (A32 code has no Thumb bit).
- IL handlers still to port toward full arm64 parity: `ClosureCall`, type-test chains (`InstanceOf` /
  `LoadTaggedClassIdMayBeSmi`), async/await state machine, register-indexed array-element ops, and the
  prologue parameter-setup (`SetupParameters`).

### Implementation
New/changed files: `blutter/src/Disassembler_arm.{h,cpp}` (capstone `CS_ARCH_ARM` / `CS_MODE_ARM`),
`blutter/src/CodeAnalyzer_arm.cpp` (A32 IL handlers), ELF32 loading in `ElfHelper.cpp`,
`scripts/CMakeLists.txt` (allow the 32-bit host build and the `arm` target), and small
32-bit-portability fixes in `blutter.py`, `dartvm_fetch_build.py`, `DartApp.cpp`, `DartClass.cpp`,
`DartFunction.cpp`, `DartDumper.cpp`. No patch to the fetched Dart SDK source is required.
