"""CPU mode constants, register tables, PE machine detection."""

import struct

MODE_X16 = "x16"
MODE_X86 = "x86"
MODE_X64 = "x64"


# Register name banks, indexed by (register number, size)
REG_64     = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
REG_32     = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
REG_16     = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
REG_8      = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
REG_8_REX  = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"]

REG_64_REX = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
REG_32_REX = ["r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"]
REG_16_REX = ["r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"]
REG_8_REX_EXT = ["r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"]

REG_XMM = [f"xmm{i}" for i in range(16)]
REG_YMM = [f"ymm{i}" for i in range(16)]
REG_SEG = ["es", "cs", "ss", "ds", "fs", "gs"]


# PE machine types -> our mode strings
IMAGE_FILE_MACHINE_I386  = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM   = 0x01C0
IMAGE_FILE_MACHINE_ARMNT = 0x01C4
IMAGE_FILE_MACHINE_ARM64 = 0xAA64

_MACHINE_TO_MODE = {
    IMAGE_FILE_MACHINE_I386:  MODE_X86,
    IMAGE_FILE_MACHINE_AMD64: MODE_X64,
}


def pe_machine_mode(data):
    """Return MODE_X86 / MODE_X64 from a PE header, or None if the file
    isn't a PE or uses an architecture we don't decode."""
    if len(data) < 0x40 or data[0:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 0x18 > len(data):
        return None
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    coff = e_lfanew + 4
    machine = struct.unpack_from("<H", data, coff)[0]
    return _MACHINE_TO_MODE.get(machine)


def is_64(mode):
    return mode == MODE_X64


def pointer_size(mode):
    return 8 if mode == MODE_X64 else 4


def capstone_mode(mode):
    """Return the capstone CS_MODE_* constant for our mode string.
    Returns None if capstone isn't installed."""
    try:
        import capstone
    except ImportError:
        return None
    return {
        MODE_X16: capstone.CS_MODE_16,
        MODE_X86: capstone.CS_MODE_32,
        MODE_X64: capstone.CS_MODE_64,
    }.get(mode, capstone.CS_MODE_64)
