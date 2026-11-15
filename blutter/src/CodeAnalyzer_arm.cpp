#include "pch.h"
#include "CodeAnalyzer.h"
#include "DartApp.h"
#include "VarValue.h"
#include "DartThreadInfo.h"
#include <source_location>
#include <unordered_set>

// 32-bit ARM (armeabi-v7a) Dart AOT code analyzer — ARM/A32 mode (fixed 4-byte,
// kInstrSize=4, kPCReadOffset=8), NOT Thumb-2. Ported handler-group by group on top
// of a full UnknownInstr fallback. Dart arm regs (Disassembler_arm.h): PP=R5,
// THR=R10(sl), SP=R13, FP=R11(fp), TMP=IP/R12(ip), ARGS_DESC=R4, CODE=R6.

#if defined(TARGET_ARCH_ARM)
#ifndef NO_CODE_ANALYSIS

class InsnMarker {
public:
	explicit InsnMarker(AsmIterator& insn) : insn(insn), mark(insn.Current()) {}
	~InsnMarker() { if (mark) insn.SetCurrent(mark); }
	int64_t Take() { auto res = mark->address; mark = nullptr; return res; }
	cs_insn* Insn() { return mark; }
private:
	AsmIterator& insn;
	cs_insn* mark;
};

class InsnException {
public:
	explicit InsnException(const char* cond, AsmIterator& insn, const std::source_location& location = std::source_location::current())
		: cond{ cond }, insn{ insn.Current() }, location{ location } {}
	std::string cond;
	cs_insn* insn;
	std::source_location location;
};

#define INSN_ASSERT(cond) \
  do { if (!(cond)) throw InsnException(#cond, insn); } while (false)

static VarValue* getPoolObject(DartApp& app, intptr_t offset, A64::Register dstReg)
{
	intptr_t idx = dart::ObjectPool::IndexFromOffset(offset);
	auto& pool = app.GetObjectPool();
	auto objType = pool.TypeAt(idx);
	// see how the EntryType is handled from vm/object_service.cc - ObjectPool::PrintJSONImpl()
	if (objType == dart::ObjectPool::EntryType::kTaggedObject) {
		//val = (uintptr_t)pool.ObjectAt(idx);
		auto ptr = pool.ObjectAt(idx);
		// Smi is special case. Have to handle first
		if (!ptr.IsHeapObject()) {
			return new VarInteger(dart::RawSmiValue(dart::Smi::RawCast(ptr)), dart::kSmiCid);
		}

		if (ptr.IsRawNull())
			return new VarNull();

		auto& obj = dart::Object::Handle(ptr);
		if (obj.IsString())
			return new VarString(dart::String::Cast(obj).ToCString());

		// use TypedData or TypedDataBase ?
		if (obj.IsTypedData()) {
			//dart::kTypedDataInt32ArrayCid;
			//auto& data = dart::TypedData::Cast(obj);
			return new VarExpression(std::format("{}", obj.ToCString()), (int32_t)obj.GetClassId());
		}

		switch (obj.GetClassId()) {
		case dart::kSmiCid:
			return new VarInteger(dart::Smi::Cast(obj).Value(), dart::kSmiCid);
		case dart::kMintCid:
			return new VarInteger(MintValue(dart::Mint::Cast(obj)), dart::kMintCid);
		case dart::kDoubleCid:
			return new VarDouble(dart::Double::Cast(obj).value());
		case dart::kBoolCid:
			return new VarBoolean(dart::Bool::Cast(obj).value());
		case dart::kNullCid:
			return new VarNull();
		case dart::kCodeCid: {
			const auto& code = dart::Code::Cast(obj);
			auto stub = app.GetFunction(code.EntryPoint() - app.base());
			ASSERT(stub);
			return new VarFunctionCode(*stub);
		}
		case dart::kFieldCid: {
			const auto& field = dart::Field::Cast(obj);
			auto dartCls = app.GetClass(field.Owner().untag()->id());
			auto dartField = dartCls->FindField(field.TargetOffset());
			//auto dartField = app.GetStaticField(field.TargetOffset());
			ASSERT(dartField);
			return new VarField(*dartField);
		}
		case dart::kArrayCid:
		case dart::kImmutableArrayCid:
			return new VarArray(dart::Array::Cast(obj).ptr());
		// should function and closure be their var types?
		case dart::kFunctionCid:
		case dart::kClosureCid:
		case dart::kConstMapCid:
			// TODO: map
		case dart::kConstSetCid:
			// TODO: set
			return new VarExpression(std::format("{}", obj.ToCString()), (int32_t)obj.GetClassId());
#ifdef HAS_RECORD_TYPE
		case dart::kRecordCid: {
			// temporary expression for Record object (need full object for analysis)
			//const auto& rec = dart::Record::Cast(obj);
			return new VarExpression(std::format("{}", obj.ToCString()), (int32_t)obj.GetClassId());
		}
#endif
		case dart::kTypeParametersCid:
			throw std::runtime_error("Type parameter in Object Pool");
		case dart::kTypeCid:
			return new VarType(*app.TypeDb()->FindOrAdd(dart::Type::Cast(obj).ptr()));
#ifdef HAS_RECORD_TYPE
		case dart::kRecordTypeCid:
			return new VarRecordType(*app.TypeDb()->FindOrAdd(dart::RecordType::Cast(obj).ptr()));
#endif
		case dart::kTypeParameterCid:
			return new VarTypeParameter(*app.TypeDb()->FindOrAdd(dart::TypeParameter::Cast(obj).ptr()));
		case dart::kFunctionTypeCid:
			return new VarFunctionType(*app.TypeDb()->FindOrAdd(dart::FunctionType::Cast(obj).ptr()));
		case dart::kTypeArgumentsCid: {
			return new VarTypeArgument(*app.TypeDb()->FindOrAdd(dart::TypeArguments::Cast(obj).ptr()));
		}
		case dart::kSentinelCid:
			return new VarSentinel();
		case dart::kUnlinkedCallCid: {
			// ARM32: pool entries are kWordSize=4 apart (arm64 uses +8). The UnlinkedCall's
			// target code address is in the next pool entry.
			intptr_t idx = dart::ObjectPool::IndexFromOffset(offset + 4);
			ASSERT(pool.TypeAt(idx) == dart::ObjectPool::EntryType::kImmediate);
			auto imm = pool.RawValueAt(idx);
			auto dartFn = app.GetFunction(imm - app.base());
			if (dartFn == nullptr)
				return new VarExpression(std::format("UnlinkedCall({:#x})", (uint64_t)(imm - app.base())), (int32_t)dart::kUnlinkedCallCid);
			return new VarUnlinkedCall(*dartFn->AsStub());
		}
		case dart::kSubtypeTestCacheCid:
			return new VarSubtypeTestCache();
		case dart::kInt32x4Cid:
		case dart::kFloat32x4Cid:
		case dart::kFloat64x2Cid:
			return new VarExpression(std::format("{}", obj.ToCString()), (int32_t)obj.GetClassId()); 
		case dart::kLibraryPrefixCid:
			// TODO: handle LibraryPrefix object
		case dart::kInstanceCid:
			return new VarInstance(app.GetClass(dart::kInstanceCid));
		}

		if (obj.IsInstance()) {
			auto dartCls = app.GetClass(obj.GetClassId());
			if (dartCls->Id() < dart::kNumPredefinedCids) {
				std::cerr << std::format("Unhandle predefined class {} ({})\n", dartCls->Name(), dartCls->Id());
			}
			return new VarInstance(dartCls);
		}

		throw std::runtime_error("unhandle object class in getPoolObject");
		//auto txt = std::format("XXX: {}", obj.ToCString());
		//return new VarExpression(txt);
	}
	else if (objType == dart::ObjectPool::EntryType::kImmediate) {
		auto imm = pool.RawValueAt(idx);
		if (dstReg.IsDecimal())
			return new VarDouble(*((double*)&imm), VarType::NativeDouble);
		return new VarInteger(imm, VarValue::NativeInt);
	}
	else if (objType == dart::ObjectPool::EntryType::kNativeFunction) {
		//val = pool.RawValueAt(idx);
		throw std::runtime_error("getting native function pool object from Dart code");
	}
	else {
		throw std::runtime_error(std::format("unknown pool object type: {}", (int)objType).c_str());
	}
}



class FunctionAnalyzer {
public:
	FunctionAnalyzer(AnalyzedFnData* fnInfo, DartFunction* dartFn, AsmInstructions& asm_insns, DartApp& app)
		: fnInfo{ fnInfo }, dartFn{ dartFn }, asm_insns{ asm_insns }, app{ app } {}

	void asm2il();
	void printInsnException(InsnException& e);

	void setAsmTextDataPool(uint64_t addr, uint64_t offset) {
		auto& t = fnInfo->asmTexts.AtAddr(addr); t.dataType = AsmText::PoolOffset; t.poolOffset = offset;
	}
	void setAsmTextDataBoolean(uint64_t addr, bool b) {
		auto& t = fnInfo->asmTexts.AtAddr(addr); t.dataType = AsmText::Boolean; t.boolVal = b;
	}
	void setAsmTextDataCall(uint64_t addr, uint64_t callAddress) {
		auto& t = fnInfo->asmTexts.AtAddr(addr); t.dataType = AsmText::Call; t.callAddress = callAddress;
	}

	std::unique_ptr<EnterFrameInstr> processEnterFrameInstr(AsmIterator& insn);
	std::unique_ptr<LeaveFrameInstr> processLeaveFrameInstr(AsmIterator& insn);
	std::unique_ptr<AllocateStackInstr> processAllocateStackInstr(AsmIterator& insn);
	std::unique_ptr<CheckStackOverflowInstr> processCheckStackOverflowInstr(AsmIterator& insn);
	std::unique_ptr<ReturnInstr> processReturnInstr(AsmIterator& insn);
	std::unique_ptr<CallInstr> processCallInstr(AsmIterator& insn);

	struct ObjectPoolInstr {
		A64::Register dstReg;
		VarItem item{};
		bool isWrite{ false };
		bool IsSet() const { return dstReg.IsSet(); }
	};
	ObjectPoolInstr getObjectPoolInstruction(AsmIterator& insn);
	std::unique_ptr<ILInstr> processObjectPoolInstr(AsmIterator& insn);
	std::unique_ptr<LoadValueInstr> processLoadValueNoObjectPoolInstr(AsmIterator& insn);
	std::unique_ptr<MoveRegInstr> processMoveRegInstr(AsmIterator& insn);
	std::unique_ptr<LoadClassIdInstr> processLoadClassIdInstr(AsmIterator& insn);
	std::unique_ptr<ILInstr> processLoadStore(AsmIterator& insn);
	std::unique_ptr<GdtCallInstr> processGdtCallInstr(AsmIterator& insn);
	std::unique_ptr<BranchIfSmiInstr> processBranchIfSmiInstr(AsmIterator& insn);
	std::unique_ptr<WriteBarrierInstr> processWriteBarrierInstr(AsmIterator& insn);
	std::unique_ptr<AllocateObjectInstr> processTryAllocateObject(AsmIterator& insn);
	std::unique_ptr<ILInstr> processLoadFieldTableInstr(AsmIterator& insn);
	std::unique_ptr<BoxInt64Instr> processBoxInt64Instr(AsmIterator& insn);
	std::unique_ptr<BoxInt64Instr> processBoxInteger32Instr(AsmIterator& insn);
	std::unique_ptr<LoadInt32Instr> processLoadInt32FromBoxOrSmiInstr(AsmIterator& insn);

	// helper: capstone arm_reg operand -> A64::Register (R0..R15 numbering)
	static A64::Register ToA64Reg(int cs_reg) { return A64::Register{ ToDartReg((arm_reg)cs_reg) }; }

private:
	AnalyzedFnData* fnInfo;
	DartFunction* dartFn;
	AsmInstructions& asm_insns;
	DartApp& app;
};

void FunctionAnalyzer::printInsnException(InsnException& e)
{
	std::cerr << "Analyzing error at " << std::hex << (e.insn ? e.insn->address : 0) << std::dec
		<< " (" << e.location.file_name() << ":" << e.location.line() << "): " << e.cond << "\n";
}

// EnterFrame: push {fp, lr} ; add fp, sp, #0   (or mov fp, sp)
std::unique_ptr<EnterFrameInstr> FunctionAnalyzer::processEnterFrameInstr(AsmIterator& insn)
{
	if (insn.id() != ARM_INS_PUSH || insn.op_count() < 2)
		return nullptr;
	bool hasFp = false, hasLr = false;
	for (int i = 0; i < insn.op_count(); i++) {
		const auto r = (arm_reg)insn.ops(i).reg;
		if (r == CSREG_DART_FP) hasFp = true;
		else if (r == ARM_REG_LR) hasLr = true;
	}
	if (!hasFp || !hasLr)
		return nullptr;

	InsnMarker marker(insn);
	const auto ins0_addr = insn.address();
	++insn;
	const bool addForm = insn.id() == ARM_INS_ADD && insn.ops(0).reg == CSREG_DART_FP &&
		insn.ops(1).reg == CSREG_DART_SP && insn.ops(2).type == ARM_OP_IMM && insn.ops(2).imm == 0;
	const bool movForm = insn.id() == ARM_INS_MOV && insn.ops(0).reg == CSREG_DART_FP &&
		insn.ops(1).reg == CSREG_DART_SP;
	if (!addForm && !movForm)
		return nullptr;
	++insn;
	marker.Take();
	fnInfo->useFramePointer = true;
	return std::make_unique<EnterFrameInstr>(insn.Wrap(ins0_addr));
}

// LeaveFrame: sub sp, fp, #0  (or mov sp, fp). The fp restore + return is the
// following `pop {fp, pc}`, handled by processReturnInstr.
std::unique_ptr<LeaveFrameInstr> FunctionAnalyzer::processLeaveFrameInstr(AsmIterator& insn)
{
	const bool subForm = insn.id() == ARM_INS_SUB && insn.ops(0).reg == CSREG_DART_SP &&
		insn.ops(1).reg == CSREG_DART_FP && insn.ops(2).type == ARM_OP_IMM && insn.ops(2).imm == 0;
	const bool movForm = insn.id() == ARM_INS_MOV && insn.ops(0).reg == CSREG_DART_SP &&
		insn.ops(1).reg == CSREG_DART_FP;
	if (!subForm && !movForm)
		return nullptr;
	const auto ins0_addr = insn.address();
	++insn;
	return std::make_unique<LeaveFrameInstr>(insn.Wrap(ins0_addr));
}

// AllocateStack: sub sp, sp, #imm
std::unique_ptr<AllocateStackInstr> FunctionAnalyzer::processAllocateStackInstr(AsmIterator& insn)
{
	if (insn.id() == ARM_INS_SUB && insn.ops(0).reg == CSREG_DART_SP &&
		insn.ops(1).reg == CSREG_DART_SP && insn.ops(2).type == ARM_OP_IMM) {
		const auto stackSize = (uint32_t)insn.ops(2).imm;
		fnInfo->stackSize = stackSize;
		const auto ins0_addr = insn.address();
		++insn;
		return std::make_unique<AllocateStackInstr>(insn.Wrap(ins0_addr), stackSize);
	}
	return nullptr;
}

// CheckStackOverflow: ldr ip, [THR, #stack_limit] ; cmp sp, ip ; b{l}{ls|hi} #stub
std::unique_ptr<CheckStackOverflowInstr> FunctionAnalyzer::processCheckStackOverflowInstr(AsmIterator& insn)
{
	if (insn.id() != ARM_INS_LDR || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_MEM ||
		(arm_reg)insn.ops(1).mem.base != CSREG_DART_THR || insn.ops(1).mem.disp != AOT_Thread_stack_limit_offset)
		return nullptr;
	if ((arm_reg)insn.ops(0).reg != CSREG_DART_TMP)
		return nullptr;

	InsnMarker marker(insn);
	const auto ins0_addr = insn.address();
	++insn;
	if (!(insn.id() == ARM_INS_CMP && insn.ops(0).reg == CSREG_DART_SP && (arm_reg)insn.ops(1).reg == CSREG_DART_TMP))
		return nullptr;
	++insn;
	if (!((insn.id() == ARM_INS_B || insn.id() == ARM_INS_BL) && insn.ops(0).type == ARM_OP_IMM))
		return nullptr;
	uint64_t target = (uint64_t)insn.ops(0).imm;
	const auto cc = insn.cc();
	++insn;
	if (cc == ARM_CC_HI && (insn.id() == ARM_INS_B || insn.id() == ARM_INS_BL) && insn.ops(0).type == ARM_OP_IMM) {
		target = (uint64_t)insn.ops(0).imm;
		++insn;
	}
	marker.Take();
	if (fnInfo->firstCheckStackOverflowAddr == 0)
		fnInfo->firstCheckStackOverflowAddr = ins0_addr;
	return std::make_unique<CheckStackOverflowInstr>(insn.Wrap(ins0_addr), target);
}

// Return: pop {..., pc}  (also restores fp)  OR  bx lr
std::unique_ptr<ReturnInstr> FunctionAnalyzer::processReturnInstr(AsmIterator& insn)
{
	if (insn.id() == ARM_INS_POP) {
		bool hasPc = false;
		for (int i = 0; i < insn.op_count(); i++)
			if ((arm_reg)insn.ops(i).reg == ARM_REG_PC) hasPc = true;
		if (!hasPc)
			return nullptr;
		const auto ins0_addr = insn.address();
		++insn;
		return std::make_unique<ReturnInstr>(insn.Wrap(ins0_addr));
	}
	if (insn.id() == ARM_INS_BX && (arm_reg)insn.ops(0).reg == ARM_REG_LR) {
		const auto ins0_addr = insn.address();
		++insn;
		return std::make_unique<ReturnInstr>(insn.Wrap(ins0_addr));
	}
	return nullptr;
}

// Call: unconditional bl #target. Also a tail `b #target` to outside the function.
std::unique_ptr<CallInstr> FunctionAnalyzer::processCallInstr(AsmIterator& insn)
{
	if (insn.id() == ARM_INS_BL && insn.cc() == ARM_CC_AL && insn.ops(0).type == ARM_OP_IMM) {
		const auto target = (uint64_t)insn.ops(0).imm;
		const auto ins0_addr = insn.address();
		setAsmTextDataCall(ins0_addr, target);
		++insn;
		return std::make_unique<CallInstr>(insn.Wrap(ins0_addr), app.GetFunction(target), target);
	}
	if (insn.id() == ARM_INS_B && insn.cc() == ARM_CC_AL && insn.ops(0).type == ARM_OP_IMM) {
		const auto target = (uint64_t)insn.ops(0).imm;
		if (target < dartFn->Address() || target >= dartFn->AddressEnd()) {
			const auto ins0_addr = insn.address();
			setAsmTextDataCall(ins0_addr, target);
			++insn;
			return std::make_unique<CallInstr>(insn.Wrap(ins0_addr), app.GetFunction(target), target);
		}
	}
	return nullptr;
}

// Object pool access (A32):
//   small: ldr/str rN, [PP, #off]
//   large: add rX, PP, #hi ; ldr/str rN, [rX, #lo]
FunctionAnalyzer::ObjectPoolInstr FunctionAnalyzer::getObjectPoolInstruction(AsmIterator& insn)
{
	int64_t offset = 0;
	bool isWrite = false;
	A64::Register dstReg;
	InsnMarker marker(insn);

	if (insn.id() == ARM_INS_LDR || insn.id() == ARM_INS_STR) {
		if (insn.op_count() >= 2 && insn.ops(1).type == ARM_OP_MEM &&
			(arm_reg)insn.ops(1).mem.base == CSREG_DART_PP && insn.ops(1).mem.index == ARM_REG_INVALID) {
			offset = insn.ops(1).mem.disp;
			dstReg = ToA64Reg(insn.ops(0).reg);
			isWrite = (insn.id() == ARM_INS_STR);
			++insn;
		}
	}
	else if (insn.id() == ARM_INS_ADD) {
		if ((arm_reg)insn.ops(1).reg == CSREG_DART_PP && insn.ops(2).type == ARM_OP_IMM) {
			const auto base = insn.ops(2).imm;
			const auto offset_reg = insn.ops(0).reg;
			++insn;
			if ((insn.id() == ARM_INS_LDR || insn.id() == ARM_INS_STR) && insn.op_count() >= 2 &&
				insn.ops(1).type == ARM_OP_MEM && insn.ops(1).mem.base == offset_reg &&
				insn.ops(1).mem.index == ARM_REG_INVALID) {
				offset = base + insn.ops(1).mem.disp;
				dstReg = ToA64Reg(insn.ops(0).reg);
				isWrite = (insn.id() == ARM_INS_STR);
				++insn;
			}
		}
	}

	if (!dstReg.IsSet())
		return ObjectPoolInstr{};

	setAsmTextDataPool(marker.Take(), offset);
	auto val = getPoolObject(app, offset, dstReg);
	return ObjectPoolInstr{ dstReg, VarItem{ VarStorage::NewPool((int)offset), val }, isWrite };
}

std::unique_ptr<ILInstr> FunctionAnalyzer::processObjectPoolInstr(AsmIterator& insn)
{
	const auto ins0_addr = insn.address();
	auto objPoolInstr = getObjectPoolInstruction(insn);
	if (objPoolInstr.IsSet()) {
		if (objPoolInstr.isWrite)
			return std::make_unique<StoreObjectPoolInstr>(insn.Wrap(ins0_addr), objPoolInstr.dstReg, objPoolInstr.item.storage.offset);
		return std::make_unique<LoadValueInstr>(insn.Wrap(ins0_addr), objPoolInstr.dstReg, std::move(objPoolInstr.item));
	}
	return nullptr;
}

// Immediate load: movw rN,#lo (+ movt rN,#hi) ; or mov rN,#imm ; or mvn rN,#imm
std::unique_ptr<LoadValueInstr> FunctionAnalyzer::processLoadValueNoObjectPoolInstr(AsmIterator& insn)
{
	const auto ins0_addr = insn.address();
	int64_t imm = 0;
	A64::Register dstReg;
	if (insn.IsMovz()) {
		imm = insn.ops(1).imm;
		const auto tmpReg = insn.ops(0).reg;
		++insn;
		if (insn.id() == ARM_INS_MOVT && (arm_reg)insn.ops(0).reg == (arm_reg)tmpReg && insn.ops(1).type == ARM_OP_IMM) {
			imm |= (int64_t)insn.ops(1).imm << 16;
			++insn;
		}
		dstReg = ToA64Reg(tmpReg);
	}
	else if (insn.id() == ARM_INS_MVN && insn.ops(1).type == ARM_OP_IMM) {
		imm = ~(int64_t)insn.ops(1).imm;
		dstReg = ToA64Reg(insn.ops(0).reg);
		++insn;
	}
	if (dstReg.IsSet()) {
		auto item = VarItem{ VarStorage::Immediate, new VarInteger{imm, VarValue::NativeInt} };
		return std::make_unique<LoadValueInstr>(insn.Wrap(ins0_addr), dstReg, std::move(item));
	}
	return nullptr;
}

// Register move: mov rD, rS
std::unique_ptr<MoveRegInstr> FunctionAnalyzer::processMoveRegInstr(AsmIterator& insn)
{
	if (insn.id() == ARM_INS_MOV && insn.op_count() == 2 && insn.ops(1).type == ARM_OP_REG) {
		const auto ins0_addr = insn.address();
		const A64::Register dstReg = ToA64Reg(insn.ops(0).reg);
		const A64::Register srcReg = ToA64Reg(insn.ops(1).reg);
		++insn;
		return std::make_unique<MoveRegInstr>(insn.Wrap(ins0_addr), dstReg, srcReg);
	}
	return nullptr;
}

// LoadClassId: ldr cid, [obj, #-1] (load tags) ; ubfx cid, cid, #12, #20
std::unique_ptr<LoadClassIdInstr> FunctionAnalyzer::processLoadClassIdInstr(AsmIterator& insn)
{
	if (insn.id() != ARM_INS_LDR || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_MEM ||
		insn.ops(1).mem.disp != -1 || insn.ops(1).mem.index != ARM_REG_INVALID)
		return nullptr;
	const auto objReg = ToA64Reg(insn.ops(1).mem.base);
	const auto cidReg = insn.ops(0).reg;
	InsnMarker marker(insn);
	const auto ins0 = insn.address();
	++insn;
	if (insn.id() == ARM_INS_UBFX && (arm_reg)insn.ops(0).reg == (arm_reg)cidReg &&
		(arm_reg)insn.ops(1).reg == (arm_reg)cidReg && insn.ops(2).imm == kUntaggedObjectClassIdTagPos &&
		insn.ops(3).imm == dart::UntaggedObject::kClassIdTagSize) {
		++insn;
		marker.Take();
		return std::make_unique<LoadClassIdInstr>(insn.Wrap(ins0), objReg, ToA64Reg(cidReg));
	}
	return nullptr;
}

// Simplified object field load/store: ldr/str rVal, [rObj, #off] (off>0, rObj a general reg).
// Array-with-write-barrier / typed-data / register-indexed cases fall back to raw disassembly.
std::unique_ptr<ILInstr> FunctionAnalyzer::processLoadStore(AsmIterator& insn)
{
	int isLoad = -1;
	switch (insn.id()) {
	case ARM_INS_LDR: case ARM_INS_LDRB: case ARM_INS_LDRSB: case ARM_INS_LDRH: case ARM_INS_LDRSH: isLoad = 1; break;
	case ARM_INS_STR: case ARM_INS_STRB: case ARM_INS_STRH: isLoad = 0; break;
	default: return nullptr;
	}
	if (insn.writeback() || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_MEM)
		return nullptr;
	const auto base = (arm_reg)insn.ops(1).mem.base;
	const auto off = insn.ops(1).mem.disp;
	if (base == CSREG_DART_FP || base == CSREG_DART_SP || base == CSREG_DART_PP || base == CSREG_DART_THR)
		return nullptr;
	if (off <= 0 || insn.ops(1).mem.index != ARM_REG_INVALID)
		return nullptr;
	const auto valReg = ToA64Reg(insn.ops(0).reg);
	const auto objReg = ToA64Reg(base);
	const auto ins0 = insn.address();
	++insn;
	if (isLoad)
		return std::make_unique<LoadFieldInstr>(insn.Wrap(ins0), valReg, objReg, (uint32_t)off);
	return std::make_unique<StoreFieldInstr>(insn.Wrap(ins0), valReg, objReg, (uint32_t)off);
}

// GDT (global dispatch table) call:
//   [sub/add lr, cidReg, #off]  ; ldr lr, [DISPATCH_TABLE(r7), idxReg, lsl #2]  ; blx lr
std::unique_ptr<GdtCallInstr> FunctionAnalyzer::processGdtCallInstr(AsmIterator& insn)
{
	InsnMarker marker(insn);
	const auto start_addr = insn.address();
	int64_t offset = 0;
	if ((insn.id() == ARM_INS_SUB || insn.id() == ARM_INS_ADD) && (arm_reg)insn.ops(0).reg == CSREG_DART_LR &&
		insn.op_count() >= 3 && insn.ops(2).type == ARM_OP_IMM) {
		offset = insn.ops(2).imm;
		if (insn.id() == ARM_INS_SUB) offset = -offset;
		++insn;
	}
	if (!(insn.id() == ARM_INS_LDR && (arm_reg)insn.ops(0).reg == CSREG_DART_LR && insn.op_count() >= 2 &&
		insn.ops(1).type == ARM_OP_MEM && (arm_reg)insn.ops(1).mem.base == CSREG_DART_DISPATCH_TABLE &&
		insn.ops(1).mem.index != ARM_REG_INVALID))
		return nullptr;
	++insn;
	if (!(insn.id() == ARM_INS_BLX && (arm_reg)insn.ops(0).reg == CSREG_DART_LR))
		return nullptr;
	++insn;
	marker.Take();
	return std::make_unique<GdtCallInstr>(insn.Wrap(start_addr), offset);
}

// BranchIfSmi: tst rObj, #kSmiTagMask ; beq #branchAddr   (Z set when value is a Smi)
std::unique_ptr<BranchIfSmiInstr> FunctionAnalyzer::processBranchIfSmiInstr(AsmIterator& insn)
{
	if (insn.id() != ARM_INS_TST || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_IMM ||
		insn.ops(1).imm != dart::kSmiTagMask)
		return nullptr;
	const auto objReg = ToA64Reg(insn.ops(0).reg);
	InsnMarker marker(insn);
	const auto ins0 = insn.address();
	++insn;
	if (!(insn.id() == ARM_INS_B && insn.cc() == ARM_CC_EQ && insn.ops(0).type == ARM_OP_IMM))
		return nullptr;
	const auto branchAddr = (int64_t)insn.ops(0).imm;
	++insn;
	marker.Take();
	return std::make_unique<BranchIfSmiInstr>(insn.Wrap(ins0), objReg, branchAddr);
}

// Write barrier (Assembler::StoreBarrier / StoreIntoArrayBarrier on A32). Example:
//   [tst rVal, #1 ; beq #cont]                 ; optional BranchIfSmi (value can be Smi)
//   ldrb ip, [rObj, #-1]                       ; TMP = object tags
//   ldrb lr,  [rVal, #-1]                      ; scratch(lr) = value tags
//   and  ip, lr, ip, lsr #2
//   ldr  lr, [THR, #write_barrier_mask]
//   tst  ip, lr
//   blne #stub                                 ; conditional call (A32 folds the branch-over)
std::unique_ptr<WriteBarrierInstr> FunctionAnalyzer::processWriteBarrierInstr(AsmIterator& insn)
{
	InsnMarker marker(insn);
	const auto ins0 = insn.address();
	A64::Register objReg, valReg;
	int64_t contSmiAddr = -1;

	// optional BranchIfSmi prefix
	if (insn.id() == ARM_INS_TST && insn.op_count() >= 2 && insn.ops(1).type == ARM_OP_IMM &&
		insn.ops(1).imm == dart::kSmiTagMask) {
		InsnMarker pm(insn);
		const auto vreg = ToA64Reg(insn.ops(0).reg);
		++insn;
		if (insn.id() == ARM_INS_B && insn.cc() == ARM_CC_EQ && insn.ops(0).type == ARM_OP_IMM) {
			valReg = vreg;
			contSmiAddr = (int64_t)insn.ops(0).imm;
			++insn;
			pm.Take();
		}
		// else: pm rewinds to the tst; the ldrb check below then fails -> graceful rewind
	}

	// ldrb ip(TMP), [rObj, #-1]
	if (insn.id() != ARM_INS_LDRB || (arm_reg)insn.ops(0).reg != CSREG_DART_TMP ||
		insn.op_count() < 2 || insn.ops(1).type != ARM_OP_MEM || insn.ops(1).mem.disp != -1 ||
		insn.ops(1).mem.index != ARM_REG_INVALID)
		return nullptr; // not a write barrier
	objReg = ToA64Reg(insn.ops(1).mem.base);
	++insn;

	// ldrb scratch(lr), [rVal, #-1]
	if (insn.id() != ARM_INS_LDRB || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_MEM ||
		insn.ops(1).mem.disp != -1)
		return nullptr;
	{
		const auto vr = ToA64Reg(insn.ops(1).mem.base);
		if (valReg.IsSet()) { INSN_ASSERT(valReg == vr); }
		else valReg = vr;
	}
	++insn;

	// and ip, lr, ip, lsr #2
	INSN_ASSERT(insn.id() == ARM_INS_AND);
	++insn;

	// ldr lr, [THR, #write_barrier_mask]
	if (insn.id() != ARM_INS_LDR || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_MEM ||
		(arm_reg)insn.ops(1).mem.base != CSREG_DART_THR ||
		insn.ops(1).mem.disp != AOT_Thread_write_barrier_mask_offset)
		return nullptr;
	++insn;

	// tst ip, lr
	INSN_ASSERT(insn.id() == ARM_INS_TST);
	++insn;

	// blne #stub  (conditional call to the barrier stub)
	bool isArray = false;
	if (insn.id() == ARM_INS_BL && insn.cc() == ARM_CC_NE && insn.ops(0).type == ARM_OP_IMM) {
		auto stub = app.GetFunction((uint64_t)insn.ops(0).imm);
		if (stub && stub->IsStub())
			isArray = (reinterpret_cast<DartStub*>(stub)->kind == DartStub::ArrayWriteBarrierStub);
		setAsmTextDataCall(insn.address(), (uint64_t)insn.ops(0).imm);
		++insn;
	}
	else {
		return nullptr;
	}

	// the optional smi-branch target must be the barrier's fall-through
	INSN_ASSERT(contSmiAddr == -1 || contSmiAddr == (int64_t)insn.address());

	marker.Take();
	return std::make_unique<WriteBarrierInstr>(insn.Wrap(ins0), objReg, valReg, isArray);
}

// Inline object allocation (Assembler::TryAllocateObject, A32 — two ldr instead of arm64 ldp):
//   ldr  rInst, [THR, #top]
//   add  rInst, rInst, #size
//   ldr  rTmp,  [THR, #end]
//   cmp  rTmp, rInst
//   bls  #slow
//   str  rInst, [THR, #top]
//   sub  rInst, rInst, #(size-1)
//   movw rTag, #tag_lo [ ; movt rTag, #tag_hi ]
//   str  rTag, [rInst, #-1]
std::unique_ptr<AllocateObjectInstr> FunctionAnalyzer::processTryAllocateObject(AsmIterator& insn)
{
	if (insn.id() != ARM_INS_LDR || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_MEM ||
		(arm_reg)insn.ops(1).mem.base != CSREG_DART_THR || insn.ops(1).mem.disp != AOT_Thread_top_offset)
		return nullptr;
	const auto inst_reg = (arm_reg)insn.ops(0).reg;
	InsnMarker marker(insn);
	const auto ins0 = insn.address();
	++insn;

	if (!(insn.id() == ARM_INS_ADD && (arm_reg)insn.ops(0).reg == inst_reg &&
		(arm_reg)insn.ops(1).reg == inst_reg && insn.ops(2).type == ARM_OP_IMM))
		return nullptr;
	const auto inst_size = insn.ops(2).imm;
	++insn;

	INSN_ASSERT(insn.id() == ARM_INS_LDR && (arm_reg)insn.ops(1).mem.base == CSREG_DART_THR &&
		insn.ops(1).mem.disp == AOT_Thread_end_offset);
	const auto temp_reg = (arm_reg)insn.ops(0).reg;
	++insn;

	INSN_ASSERT(insn.id() == ARM_INS_CMP && (arm_reg)insn.ops(0).reg == temp_reg &&
		(arm_reg)insn.ops(1).reg == inst_reg);
	++insn;

	INSN_ASSERT(insn.id() == ARM_INS_B && insn.cc() == ARM_CC_LS);
	++insn;

	INSN_ASSERT(insn.id() == ARM_INS_STR && (arm_reg)insn.ops(0).reg == inst_reg &&
		(arm_reg)insn.ops(1).mem.base == CSREG_DART_THR && insn.ops(1).mem.disp == AOT_Thread_top_offset);
	++insn;

	INSN_ASSERT(insn.id() == ARM_INS_SUB && (arm_reg)insn.ops(0).reg == inst_reg &&
		insn.ops(2).type == ARM_OP_IMM && insn.ops(2).imm == inst_size - 1);
	++insn;

	INSN_ASSERT(insn.IsMovz());
	const auto tag_reg = (arm_reg)insn.ops(0).reg;
	int64_t tag = insn.ops(1).imm;
	++insn;
	if (insn.id() == ARM_INS_MOVT && (arm_reg)insn.ops(0).reg == tag_reg && insn.ops(1).type == ARM_OP_IMM) {
		tag |= insn.ops(1).imm << 16;
		++insn;
	}

	INSN_ASSERT(insn.id() == ARM_INS_STR && (arm_reg)insn.ops(0).reg == tag_reg &&
		(arm_reg)insn.ops(1).mem.base == inst_reg && insn.ops(1).mem.disp == -1);
	++insn;

	const uint32_t cid = (tag >> kUntaggedObjectClassIdTagPos) & ((1 << dart::UntaggedObject::kClassIdTagSize) - 1);
	auto dartCls = app.GetClass(cid);
	if (dartCls == nullptr)
		return nullptr;

	marker.Take();
	return std::make_unique<AllocateObjectInstr>(insn.Wrap(ins0), ToA64Reg(inst_reg), *dartCls);
}

// Static field access via Thread::field_table_values (A32):
//   load:  ldr rDst, [THR, #field_table] [; add rT, rDst, #hi] ; ldr rDst, [rT, #lo]
//   store: ldr rT,   [THR, #field_table] [; add rT, rT,  #hi]  ; str rVal, [rT, #lo]
// The displacement is Smi(field_offset); fieldOffset = disp >> kSmiTagSize (display only).
std::unique_ptr<ILInstr> FunctionAnalyzer::processLoadFieldTableInstr(AsmIterator& insn)
{
	if (insn.id() != ARM_INS_LDR || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_MEM ||
		(arm_reg)insn.ops(1).mem.base != CSREG_DART_THR ||
		insn.ops(1).mem.disp != AOT_Thread_field_table_values_offset)
		return nullptr;
	const auto result_reg = (arm_reg)insn.ops(0).reg;
	auto base_reg = result_reg;
	int64_t load_offset = 0;
	InsnMarker marker(insn);
	const auto ins0 = insn.address();
	++insn;

	// optional large-offset: add rT, rBase, #hi
	if (insn.id() == ARM_INS_ADD && (arm_reg)insn.ops(1).reg == base_reg && insn.ops(2).type == ARM_OP_IMM) {
		base_reg = (arm_reg)insn.ops(0).reg;
		load_offset = insn.ops(2).imm;
		++insn;
	}

	if (insn.id() != ARM_INS_STR && insn.id() != ARM_INS_LDR)
		return nullptr;
	if (insn.op_count() < 2 || insn.ops(1).type != ARM_OP_MEM ||
		(arm_reg)insn.ops(1).mem.base != base_reg || insn.ops(1).mem.index != ARM_REG_INVALID)
		return nullptr;
	load_offset |= insn.ops(1).mem.disp;
	const auto field_offset = (uint32_t)(load_offset >> dart::kSmiTagSize);

	if (insn.id() == ARM_INS_STR) {
		const auto valReg = ToA64Reg(insn.ops(0).reg);
		++insn;
		marker.Take();
		return std::make_unique<StoreStaticFieldInstr>(insn.Wrap(ins0), valReg, field_offset);
	}
	// load: destination must be the field-table register
	if ((arm_reg)insn.ops(0).reg != result_reg)
		return nullptr;
	++insn;
	marker.Take();
	return std::make_unique<LoadStaticFieldInstr>(insn.Wrap(ins0), ToA64Reg(result_reg), field_offset);
}

// BoxInt64 (BoxInt64Instr::EmitNativeCode on A32, value is a lo/hi register pair):
//   lsl   out, lo, #1                 ; SmiTag(out, value_lo)
//   cmp   lo,  out, asr #1            ; does it round-trip through a Smi?
//   cmpeq hi,  out, asr #31           ; and the high word is pure sign-extension?
//   beq   #done                      ; yes -> out already holds the Smi
//   bl    #AllocateMintStub           ; no -> allocate a Mint (shared slow-path call)
//   str   lo, [out, #7]               ; Mint.value (low word)
//   str   hi, [out, #0xb]             ; Mint.value + 4 (high word)
// done:
std::unique_ptr<BoxInt64Instr> FunctionAnalyzer::processBoxInt64Instr(AsmIterator& insn)
{
	// capstone models `lsl out, lo, #n` as MOV-with-shift: op_count==2, the shift in ops(1).shift
	if (insn.id() != ARM_INS_LSL || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_REG ||
		insn.ops(1).shift.type != ARM_SFT_LSL || insn.ops(1).shift.value != dart::kSmiTagSize)
		return nullptr;
	const auto out_reg = (arm_reg)insn.ops(0).reg;
	const auto lo_reg = (arm_reg)insn.ops(1).reg;
	InsnMarker marker(insn);
	const auto ins0 = insn.address();
	++insn;

	// cmp lo, out, asr #1
	if (!(insn.id() == ARM_INS_CMP && insn.op_count() >= 2 && (arm_reg)insn.ops(0).reg == lo_reg &&
		(arm_reg)insn.ops(1).reg == out_reg && insn.ops(1).shift.type == ARM_SFT_ASR &&
		insn.ops(1).shift.value == dart::kSmiTagSize))
		return nullptr;
	++insn;

	// cmpeq hi, out, asr #31
	if (!(insn.id() == ARM_INS_CMP && insn.cc() == ARM_CC_EQ && insn.op_count() >= 2 &&
		(arm_reg)insn.ops(1).reg == out_reg && insn.ops(1).shift.type == ARM_SFT_ASR &&
		insn.ops(1).shift.value == 31))
		return nullptr;
	const auto hi_reg = (arm_reg)insn.ops(0).reg;
	++insn;

	// beq #done
	INSN_ASSERT(insn.id() == ARM_INS_B && insn.cc() == ARM_CC_EQ && insn.ops(0).type == ARM_OP_IMM);
	const auto doneAddr = (int64_t)insn.ops(0).imm;
	++insn;

	// Dart 3.5+: a frameless function sets up a frame just for the shared-slow-path call
	//   push {fp, lr} ; add fp, sp, #0
	bool doEnterFrame = false;
	if (!fnInfo->useFramePointer && insn.id() == ARM_INS_PUSH) {
		bool hasFp = false, hasLr = false;
		for (int i = 0; i < insn.op_count(); i++) {
			const auto r = (arm_reg)insn.ops(i).reg;
			if (r == CSREG_DART_FP) hasFp = true; else if (r == ARM_REG_LR) hasLr = true;
		}
		if (hasFp && hasLr) {
			InsnMarker fm(insn);
			++insn;
			const bool addForm = insn.id() == ARM_INS_ADD && (arm_reg)insn.ops(0).reg == CSREG_DART_FP &&
				(arm_reg)insn.ops(1).reg == CSREG_DART_SP && insn.ops(2).type == ARM_OP_IMM && insn.ops(2).imm == 0;
			const bool movForm = insn.id() == ARM_INS_MOV && (arm_reg)insn.ops(0).reg == CSREG_DART_FP &&
				(arm_reg)insn.ops(1).reg == CSREG_DART_SP;
			if (addForm || movForm) { ++insn; fm.Take(); doEnterFrame = true; }
		}
	}

	// allocate Mint via shared slow-path stub call. Other allocation variants
	// (inline TryAllocate / pool-loaded CODE + blx) fall back gracefully.
	if (insn.id() == ARM_INS_BL && insn.ops(0).type == ARM_OP_IMM) {
		setAsmTextDataCall(insn.address(), (uint64_t)insn.ops(0).imm);
		++insn;
	}
	else {
		return nullptr;
	}

	if (doEnterFrame) {
		// LeaveDartFrame: sub sp, fp, #0 (or mov sp, fp) ; pop {fp, lr}
		const bool subForm = insn.id() == ARM_INS_SUB && (arm_reg)insn.ops(0).reg == CSREG_DART_SP &&
			(arm_reg)insn.ops(1).reg == CSREG_DART_FP && insn.ops(2).type == ARM_OP_IMM && insn.ops(2).imm == 0;
		const bool movForm = insn.id() == ARM_INS_MOV && (arm_reg)insn.ops(0).reg == CSREG_DART_SP &&
			(arm_reg)insn.ops(1).reg == CSREG_DART_FP;
		if (!subForm && !movForm)
			return nullptr;
		++insn;
		if (insn.id() != ARM_INS_POP)
			return nullptr;
		++insn;
	}

	const auto loOff = (int)(dart::Mint::value_offset() - dart::kHeapObjectTag);
	// str lo, [out, #loOff]
	INSN_ASSERT(insn.id() == ARM_INS_STR && (arm_reg)insn.ops(0).reg == lo_reg &&
		insn.ops(1).type == ARM_OP_MEM && (arm_reg)insn.ops(1).mem.base == out_reg &&
		insn.ops(1).mem.disp == loOff);
	++insn;

	// str hi, [out, #loOff+4]
	INSN_ASSERT(insn.id() == ARM_INS_STR && (arm_reg)insn.ops(0).reg == hi_reg &&
		insn.ops(1).type == ARM_OP_MEM && (arm_reg)insn.ops(1).mem.base == out_reg &&
		insn.ops(1).mem.disp == loOff + 4);
	++insn;

	INSN_ASSERT((int64_t)insn.address() == doneAddr);
	marker.Take();
	return std::make_unique<BoxInt64Instr>(insn.Wrap(ins0), ToA64Reg(out_reg), ToA64Reg(lo_reg));
}

// BoxInteger32 (BoxInteger32Instr::EmitNativeCode on A32 — a single-register int32/uint32 source,
// NOT found in bina but implemented from il_arm.cc for general 32-bit apps):
//   lsl  out, value, #1                       ; SmiTag(out, value)
//   int32:  cmp value, out, asr #1    | uint32: tst value, #0xC0000000
//   beq  #done
//   [push {fp,lr} ; add fp,sp,#0]             ; frameless EnterDartFrame wrapper
//   bl   #AllocateMintStub
//   [sub sp,fp,#0 ; pop {fp,lr}]              ; LeaveDartFrame
//   int32:  asr temp, value, #31     | uint32: eor temp, temp, temp   ; high word
//   str  value, [out, #7]                     ; Mint.value (low word = the source)
//   str  temp,  [out, #0xb]                   ; Mint.value + 4 (high word)
// done:
// Differs from BoxInt64 by the single overflow check (no cmpeq) and the post-allocation high-word
// computation; so it must be tried AFTER processBoxInt64Instr in the matcher.
std::unique_ptr<BoxInt64Instr> FunctionAnalyzer::processBoxInteger32Instr(AsmIterator& insn)
{
	if (insn.id() != ARM_INS_LSL || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_REG ||
		insn.ops(1).shift.type != ARM_SFT_LSL || insn.ops(1).shift.value != dart::kSmiTagSize)
		return nullptr;
	const auto out_reg = (arm_reg)insn.ops(0).reg;
	const auto value_reg = (arm_reg)insn.ops(1).reg;
	InsnMarker marker(insn);
	const auto ins0 = insn.address();
	++insn;

	// overflow check: int32 uses cmp value,out,asr#1 ; uint32 uses tst value,#0xC0000000
	bool isInt32;
	if (insn.id() == ARM_INS_CMP && insn.op_count() >= 2 && (arm_reg)insn.ops(0).reg == value_reg &&
		(arm_reg)insn.ops(1).reg == out_reg && insn.ops(1).shift.type == ARM_SFT_ASR &&
		insn.ops(1).shift.value == dart::kSmiTagSize) {
		isInt32 = true;
	}
	else if (insn.id() == ARM_INS_TST && insn.op_count() >= 2 && (arm_reg)insn.ops(0).reg == value_reg &&
		insn.ops(1).type == ARM_OP_IMM && (uint32_t)insn.ops(1).imm == 0xC0000000u) {
		isInt32 = false;
	}
	else {
		return nullptr;
	}
	++insn;

	// beq #done
	if (!(insn.id() == ARM_INS_B && insn.cc() == ARM_CC_EQ && insn.ops(0).type == ARM_OP_IMM))
		return nullptr;
	const auto doneAddr = (int64_t)insn.ops(0).imm;
	++insn;

	// optional frameless EnterDartFrame: push {fp, lr} ; add fp, sp, #0
	bool doEnterFrame = false;
	if (!fnInfo->useFramePointer && insn.id() == ARM_INS_PUSH) {
		bool hasFp = false, hasLr = false;
		for (int i = 0; i < insn.op_count(); i++) {
			const auto r = (arm_reg)insn.ops(i).reg;
			if (r == CSREG_DART_FP) hasFp = true; else if (r == ARM_REG_LR) hasLr = true;
		}
		if (hasFp && hasLr) {
			InsnMarker fm(insn);
			++insn;
			const bool addForm = insn.id() == ARM_INS_ADD && (arm_reg)insn.ops(0).reg == CSREG_DART_FP &&
				(arm_reg)insn.ops(1).reg == CSREG_DART_SP && insn.ops(2).type == ARM_OP_IMM && insn.ops(2).imm == 0;
			const bool movForm = insn.id() == ARM_INS_MOV && (arm_reg)insn.ops(0).reg == CSREG_DART_FP &&
				(arm_reg)insn.ops(1).reg == CSREG_DART_SP;
			if (addForm || movForm) { ++insn; fm.Take(); doEnterFrame = true; }
		}
	}

	// bl #AllocateMintStub
	if (insn.id() == ARM_INS_BL && insn.ops(0).type == ARM_OP_IMM) {
		setAsmTextDataCall(insn.address(), (uint64_t)insn.ops(0).imm);
		++insn;
	}
	else {
		return nullptr;
	}

	if (doEnterFrame) {
		const bool subForm = insn.id() == ARM_INS_SUB && (arm_reg)insn.ops(0).reg == CSREG_DART_SP &&
			(arm_reg)insn.ops(1).reg == CSREG_DART_FP && insn.ops(2).type == ARM_OP_IMM && insn.ops(2).imm == 0;
		const bool movForm = insn.id() == ARM_INS_MOV && (arm_reg)insn.ops(0).reg == CSREG_DART_SP &&
			(arm_reg)insn.ops(1).reg == CSREG_DART_FP;
		if (!subForm && !movForm)
			return nullptr;
		++insn;
		if (insn.id() != ARM_INS_POP)
			return nullptr;
		++insn;
	}

	// high word: int32 -> asr temp, value, #31 ; uint32 -> eor temp, temp, temp
	arm_reg temp_reg;
	if (isInt32) {
		if (!(insn.id() == ARM_INS_ASR && insn.op_count() >= 2 && (arm_reg)insn.ops(1).reg == value_reg &&
			insn.ops(1).shift.type == ARM_SFT_ASR && insn.ops(1).shift.value == 31))
			return nullptr;
		temp_reg = (arm_reg)insn.ops(0).reg;
	}
	else {
		if (!(insn.id() == ARM_INS_EOR && insn.op_count() >= 3 &&
			(arm_reg)insn.ops(0).reg == (arm_reg)insn.ops(1).reg &&
			(arm_reg)insn.ops(1).reg == (arm_reg)insn.ops(2).reg))
			return nullptr;
		temp_reg = (arm_reg)insn.ops(0).reg;
	}
	++insn;

	const auto loOff = (int)(dart::Mint::value_offset() - dart::kHeapObjectTag);
	// str value, [out, #loOff]
	INSN_ASSERT(insn.id() == ARM_INS_STR && (arm_reg)insn.ops(0).reg == value_reg &&
		insn.ops(1).type == ARM_OP_MEM && (arm_reg)insn.ops(1).mem.base == out_reg &&
		insn.ops(1).mem.disp == loOff);
	++insn;

	// str temp, [out, #loOff+4]
	INSN_ASSERT(insn.id() == ARM_INS_STR && (arm_reg)insn.ops(0).reg == temp_reg &&
		insn.ops(1).type == ARM_OP_MEM && (arm_reg)insn.ops(1).mem.base == out_reg &&
		insn.ops(1).mem.disp == loOff + 4);
	++insn;

	INSN_ASSERT((int64_t)insn.address() == doneAddr);
	marker.Take();
	return std::make_unique<BoxInt64Instr>(insn.Wrap(ins0), ToA64Reg(out_reg), ToA64Reg(value_reg));
}

// Unbox integer from a box-or-Smi (UnboxInteger32Instr / UnboxInt64 on A32). Shapes:
//   64-bit:  asr  hi,  v, #31          ; sign-extend high word (Smi path)
//            asrs lo,  v, #1           ; SmiUntag, set carry = tag bit
//            blo  #done                ; carry clear => it was a Smi
//            ldr  lo, [v, #7]          ; else load Mint.value (low)
//            ldr  hi, [v, #0xb]        ; and Mint.value + 4 (high)
//   done:
//   32-bit:  asrs out, v, #1 ; blo #done ; ldr out, [v, #7] ; done:
std::unique_ptr<LoadInt32Instr> FunctionAnalyzer::processLoadInt32FromBoxOrSmiInstr(AsmIterator& insn)
{
	InsnMarker marker(insn);
	const auto ins0 = insn.address();

	// optional (64-bit form) sign-extension of the high word: asr hi, v, #31
	// (capstone: op_count==2, the shift amount lives in ops(1).shift)
	arm_reg hi_reg = ARM_REG_INVALID, hi_val = ARM_REG_INVALID;
	if (insn.id() == ARM_INS_ASR && insn.op_count() >= 2 && insn.ops(1).type == ARM_OP_REG &&
		insn.ops(1).shift.type == ARM_SFT_ASR && insn.ops(1).shift.value == 31) {
		hi_reg = (arm_reg)insn.ops(0).reg;
		hi_val = (arm_reg)insn.ops(1).reg;
		++insn;
	}

	// asrs out, v, #kSmiTagSize   (SmiUntag; the 'blo' below keys off the carry)
	if (insn.id() != ARM_INS_ASR || insn.op_count() < 2 || insn.ops(1).type != ARM_OP_REG ||
		insn.ops(1).shift.type != ARM_SFT_ASR || insn.ops(1).shift.value != dart::kSmiTagSize)
		return nullptr;
	const auto out_reg = (arm_reg)insn.ops(0).reg;
	const auto val_reg = (arm_reg)insn.ops(1).reg;
	if (hi_reg != ARM_REG_INVALID && hi_val != val_reg)
		return nullptr;
	++insn;

	// blo #done  (branch when the value is a Smi)
	if (!(insn.id() == ARM_INS_B && insn.cc() == ARM_CC_LO && insn.ops(0).type == ARM_OP_IMM))
		return nullptr;
	const auto doneAddr = (int64_t)insn.ops(0).imm;
	++insn;

	// ldr out, [v, #loOff]  -- confirms this is an unbox (not a plain shift)
	const auto loOff = (int)(dart::Mint::value_offset() - dart::kHeapObjectTag);
	if (!(insn.id() == ARM_INS_LDR && (arm_reg)insn.ops(0).reg == out_reg &&
		insn.ops(1).type == ARM_OP_MEM && (arm_reg)insn.ops(1).mem.base == val_reg &&
		insn.ops(1).mem.disp == loOff))
		return nullptr;
	++insn;

	// 64-bit form also loads the high word
	if (hi_reg != ARM_REG_INVALID) {
		INSN_ASSERT(insn.id() == ARM_INS_LDR && (arm_reg)insn.ops(0).reg == hi_reg &&
			insn.ops(1).type == ARM_OP_MEM && (arm_reg)insn.ops(1).mem.base == val_reg &&
			insn.ops(1).mem.disp == loOff + 4);
		++insn;
	}

	INSN_ASSERT((int64_t)insn.address() == doneAddr);
	marker.Take();
	return std::make_unique<LoadInt32Instr>(insn.Wrap(ins0), ToA64Reg(out_reg), ToA64Reg(val_reg));
}

typedef std::unique_ptr<ILInstr>(FunctionAnalyzer::* AsmMatcherFn)(AsmIterator& insn);
static const AsmMatcherFn matcherFns[] = {
	(AsmMatcherFn)&FunctionAnalyzer::processEnterFrameInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processLeaveFrameInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processAllocateStackInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processCheckStackOverflowInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processGdtCallInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processBoxInt64Instr,
	(AsmMatcherFn)&FunctionAnalyzer::processBoxInteger32Instr,
	(AsmMatcherFn)&FunctionAnalyzer::processLoadInt32FromBoxOrSmiInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processWriteBarrierInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processTryAllocateObject,
	(AsmMatcherFn)&FunctionAnalyzer::processLoadFieldTableInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processObjectPoolInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processLoadClassIdInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processBranchIfSmiInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processLoadStore,
	(AsmMatcherFn)&FunctionAnalyzer::processCallInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processLoadValueNoObjectPoolInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processMoveRegInstr,
	(AsmMatcherFn)&FunctionAnalyzer::processReturnInstr,
};

void FunctionAnalyzer::asm2il()
{
	AsmIterator insn(asm_insns.FirstPtr(), asm_insns.LastPtr());

	do {
		bool ok = false;
		try {
			for (auto matcher : matcherFns) {
				auto il = std::invoke(matcher, this, insn);
				if (il) {
					fnInfo->AddIL(std::move(il));
					ok = true;
					break;
				}
			}
		}
		catch (InsnException& e) {
			printInsnException(e);
		}

		if (!ok) {
			auto ins = insn.Current();
			fnInfo->AddIL(std::make_unique<UnknownInstr>(ins, fnInfo->asmTexts.AtAddr(ins->address)));
			++insn;
		}
	} while (!insn.IsEnd());
}

void CodeAnalyzer::asm2il(DartFunction* dartFn, AsmInstructions& asm_insns)
{
	FunctionAnalyzer analyzer{ dartFn->GetAnalyzedData(), dartFn, asm_insns, app };
	analyzer.asm2il();
}

AsmTexts CodeAnalyzer::convertAsm(AsmInstructions& asm_insns)
{
	std::vector<AsmText> asm_texts(asm_insns.Count());
	uint64_t first_stack_limit_addr = 0;
	int max_param_stack_offset = 0;

	for (size_t i = 0; i < asm_insns.Count(); i++) {
		auto insn = asm_insns.Ptr(i);
		auto& text_asm = asm_texts.at(i);

		text_asm.addr = insn->address;
		text_asm.dataType = AsmText::None;

		memset(text_asm.text, ' ', 16);
		const size_t mlen = strlen(insn->mnemonic);
		memcpy(text_asm.text, insn->mnemonic, mlen < 15 ? mlen : 15);
		char* ptr = text_asm.text + 16;
		const size_t avail = sizeof(text_asm.text) - 16 - 1;
		size_t n = strlen(insn->op_str);
		if (n > avail) n = avail;
		memcpy(ptr, insn->op_str, n);
		ptr[n] = '\0';

		const auto& arm = insn->detail->arm;
		for (int j = 0; j < arm.op_count; j++) {
			const auto& op = arm.operands[j];
			if (op.type != ARM_OP_MEM)
				continue;
			if ((arm_reg)op.mem.base == CSREG_DART_THR) {
				text_asm.threadOffset = op.mem.disp;
				text_asm.dataType = AsmText::ThreadOffset;
				if (first_stack_limit_addr == 0 && op.mem.disp == AOT_Thread_stack_limit_offset)
					first_stack_limit_addr = insn->address;
			}
			else if ((arm_reg)op.mem.base == CSREG_DART_FP && op.mem.disp > max_param_stack_offset) {
				max_param_stack_offset = op.mem.disp;
			}
		}
	}

	return AsmTexts{ asm_texts, first_stack_limit_addr, max_param_stack_offset };
}

#endif // NO_CODE_ANALYSIS
#endif // TARGET_ARCH_ARM
