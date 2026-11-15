#include "pch.h"
#include "Disassembler.h"

#if defined(TARGET_ARCH_ARM)

// Singleton capstone handle for 32-bit ARM register-name resolution.
static csh g_cshandle;
const char* GetCsRegisterName(arm_reg reg)
{
	if (g_cshandle == 0)
		cs_open(CS_ARCH_ARM, CS_MODE_ARM, &g_cshandle);
	return cs_reg_name(g_cshandle, reg);
}

// Dart AOT arm32 code is A32 (ARM mode, fixed 4-byte), NOT Thumb-2 (kInstrSize=4,
// kPCReadOffset=8; assembler_arm.h returns to ARM mode). Open capstone in ARM mode.
Disassembler::Disassembler(bool hasDetail)
{
	if (cs_open(CS_ARCH_ARM, CS_MODE_ARM, &cshandle) != CS_ERR_OK)
		throw std::runtime_error("Cannot open capstone engine");

	if (hasDetail)
		cs_option(cshandle, CS_OPT_DETAIL, CS_OPT_ON);
}

#endif // TARGET_ARCH_ARM