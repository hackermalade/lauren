"""AArch64 (ARMv8-A / ARMv9-A) opcode tables for the Lauren decoder.

Unlike A32, AArch64 has:
  * Fixed 4-byte instruction length (no Thumb, no interworking)
  * No per-instruction condition field (except B.cond / CSEL / CCMP)
  * 31 GPRs (X0-X30, W0-W30 as 32-bit view) + XZR/WZR (zero) + SP
  * 32 SIMD/FP registers (V0-V31, aliased as Q/D/S/H/B)
  * A hierarchical encoding: top bits [28:25] select the group,
    then further bits select the operation within the group.

Encoding groups (bits [28:25] of the 32-bit instruction word):
    100x   Data Processing -- Immediate
    101x   Branches, Exception Generating, and System
    x1x0   Loads and Stores
    x101   Data Processing -- Register
    x111   Data Processing -- Scalar FP and Advanced SIMD

Unconditional branch targets are PC-relative with the PC value being the
address of the current instruction (unlike A32 which adds +8). All
immediates are PC-relative to the *current* instruction.
"""

# ===========================================================================
# Condition codes (used only by B.cond, CSEL, CSINC, CSINV, CSNEG, CCMP, CCMN)
# ===========================================================================
# Same 4-bit codes as A32, but there is NO implicit AL on most instructions.
# 0b1110 = AL (explicit), 0b1111 = NV (never, only valid for some forms).
CONDITIONS = (
    "EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC",
    "HI", "LS", "GE", "LT", "GT", "LE", "AL", "NV",
)


# ===========================================================================
# Top-level group classifier
# ===========================================================================
# These check bits [28:25] against the standard group patterns.

def classify_group(insn_word):
    """Return the encoding group name for a 32-bit A64 instruction word,
    or None if the group is unallocated/reserved."""
    b = (insn_word >> 25) & 0xF
    if (b & 0b1010) == 0b1000:      # 100x
        return "DP-IMM"
    if (b & 0b1110) == 0b1010:      # 101x
        return "BRANCH"
    if (b & 0b0101) == 0b0100:      # x1x0
        return "LOAD-STORE"
    if (b & 0b0111) == 0b0101:      # x101
        return "DP-REG"
    if (b & 0b0111) == 0b0111:      # x111
        return "DP-SIMD-FP"
    return None


# ===========================================================================
# DATA PROCESSING -- IMMEDIATE  (bits [28:25] = 100x)
# ===========================================================================
# Sub-group selected by bits [25:23]:
#   000 / 001  PC-relative addressing (ADR, ADRP)
#   010        Add/subtract (immediate)
#   011        Add/subtract (immediate, with tags)
#   100        Logical (immediate)
#   101        Move wide (immediate)
#   110        Bitfield
#   111        Extract

# --- PC-relative addressing ------------------------------------------------
# ADR:  op=0  immlo[30:29] 10000 immhi[23:5] Rd
# ADRP: op=1  immlo[30:29] 10000 immhi[23:5] Rd
# Mask: 0x1F000000  (bits [28:24] = 10000)
PC_REL_ADDR = {
    0x10000000: "ADR",    # bit 31 = 0
    0x90000000: "ADRP",   # bit 31 = 1
}
PC_REL_ADDR_MASK = 0x1F000000

# --- Add/subtract (immediate) ---------------------------------------------
# sf op S 100010 sh imm12 Rn Rd
# sf = bit 31 (0=32-bit, 1=64-bit)
# op = bit 30 (0=ADD, 1=SUB)
# S  = bit 29 (set flags)
# sh = bit 22 (0=no shift, 1=shift left by 12)
# Mask bits [28:23] = 100010 → 0x11 << 23 = 0x08800000... use 0x1F000000
# We key on (sf, op, S) instead — cleaner for this family.
ADD_SUB_IMM = {
    (0, 0, 0): "ADD",  (1, 0, 0): "ADD",
    (0, 0, 1): "ADDS", (1, 0, 1): "ADDS",
    (0, 1, 0): "SUB",  (1, 1, 0): "SUB",
    (0, 1, 1): "SUBS", (1, 1, 1): "SUBS",
}
# Discriminator: bits [28:23] == 0b100010, bit 24 = 0, bit 22 = sh
ADD_SUB_IMM_DISCRIM = 0x11000000  # top byte of "sf=0 op=0 S=0 sh=0" pattern

# --- Add/subtract with tags (MTE, ARMv8.5) --------------------------------
# Same shape as ADD_SUB_IMM but bits [28:23] == 0b100011.
ADD_SUB_IMM_TAGGED = {
    (0, 0, 0): "ADDG", (1, 0, 0): "ADDG",
    (0, 0, 1): "SUBG", (1, 0, 1): "SUBG",
}

# --- Logical (immediate) --------------------------------------------------
# sf opc 100100 N immr imms Rn Rd
# opc (bits [30:29]): 00=AND, 01=ORR, 10=EOR, 11=ANDS
# Keyed by opc.
LOGICAL_IMM = {
    0b00: "AND",
    0b01: "ORR",
    0b10: "EOR",
    0b11: "ANDS",
}

# --- Move wide (immediate) ------------------------------------------------
# sf opc 100101 hw imm16 Rd
# opc (bits [30:29]): 00=MOVN, 10=MOVZ, 11=MOVK (01=unallocated)
# hw (bits [22:21]): shift = hw * 16
MOVE_WIDE_IMM = {
    0b00: "MOVN",
    0b10: "MOVZ",
    0b11: "MOVK",
}

# --- Bitfield -------------------------------------------------------------
# sf opc 100110 N immr imms Rn Rd
# opc (bits [30:29]): 00=SBFM, 01=BFM, 10=UBFM
# ARMv8.2 adds SBFIZ/SBFX/BFI/BFXIL/UBFIZ/UBFX aliases — those are aliases,
# not separate encodings. The decoder should compute the alias from
# immr/imms, but the raw mnemonic is one of these three.
BITFIELD = {
    0b00: "SBFM",
    0b01: "BFM",
    0b10: "UBFM",
}

# --- Extract --------------------------------------------------------------
# sf 0 0 100111 N 0 Rm imms Rn Rd
# One op: EXTR (ROR for #imm cases but the encoding is always EXTR)
EXTRACT = {
    0x13800000: "EXTR",   # bits [28:23] = 100111, N=0
    0x93C00000: "EXTR",   # bits [28:23] = 100111, N=1 (64-bit form)
}


# ===========================================================================
# BRANCHES, EXCEPTION GENERATING, SYSTEM  (bits [28:25] = 101x)
# ===========================================================================

# --- Unconditional branch (immediate) -------------------------------------
# op 00101 imm26
# op (bit 31): 0 = B, 1 = BL
# Mask: 0x7C000000  (bits [30:26] = 00101)
UNCOND_BRANCH_IMM = {
    0x14000000: "B",
    0x94000000: "BL",
}
UNCOND_BRANCH_IMM_MASK = 0x7C000000

# --- Conditional branch (immediate) ---------------------------------------
# 0101010 0 imm19 0 cond
# Mask: 0xFF000010
COND_BRANCH_IMM = {
    0x54000000: "B.cond",
}
COND_BRANCH_IMM_MASK = 0xFF000010

# --- Compare and branch / Test and branch ---------------------------------
# CBZ / CBNZ: sf 011010 op imm19 Rt
#   op (bit 24): 0 = CBZ, 1 = CBNZ
# TBZ / TBNZ: b5 011011 op b40 imm14 Rt
#   op (bit 24): 0 = TBZ, 1 = TBNZ
COMPARE_BRANCH = {
    0b0: "CBZ",
    0b1: "CBNZ",
}
TEST_BRANCH = {
    0b0: "TBZ",
    0b1: "TBNZ",
}

# --- Unconditional branch (register) --------------------------------------
# BR:  1101011 0000 11111 000000 Rn 11111
# BLR: 1101011 0001 11111 000000 Rn 11111
# RET: 1101011 0010 11111 000000 Rn 11111
# ERET:1101011 0100 11111 000000 11111 00000
# Mask bits [31:25] = 1101011, bits [20:16] pick the op.
BRANCH_REG_OP = {
    0b00000: "BR",
    0b00001: "BLR",
    0b00010: "RET",
    0b00100: "ERET",
    0b00101: "DRPS",
}
BRANCH_REG_DISCRIM = 0xD6000000  # bits [31:25] = 1101011, [24:21] = 0000

# --- Exception generating instructions ------------------------------------
# 11010100 opc imm16 op2 LL
# opc (bits [23:21]): 000=SVC, 001=HVC, 010=SMC, 011=BRK, 100=HLT,
#                     101=DCPS1, 110=DCPS2, 111=DCPS3
# Mask: bits [31:24] = 11010100 → 0xD4000000
EXCEPTION_GEN = {
    0b000: "SVC",
    0b001: "HVC",
    0b010: "SMC",
    0b011: "BRK",
    0b100: "HLT",
    0b101: "DCPS1",
    0b110: "DCPS2",
    0b111: "DCPS3",
}

# --- System instructions (MRS / MSR / SYS / SYSL / HINT) ------------------
# 1101010100 L op0 op1 CRn CRm op2 Rt
# L (bit 21): 0 = MSR (write), 1 = MRS (read); except for SYS/SYSL/HINT.
# op0 (bits [20:19]) selects the category:
#   00 = MSR/MRS (when op1..op2 encode a system register)
#   01 = SYS / SYSL (when CRn != 0b0100)
#   10 = HINT (when CRn = 0b0010)
#   11 = (barriers, CLREX, DSB, DMB, ISB, SB, TCOMMIT...)
SYSTEM_OP = {
    0b00: "MRS_MSR",
    0b01: "SYS_SYSL",
    0b10: "HINT",
    0b11: "BARRIER_OR_SYNC",
}
SYSTEM_OP_DISCRIM = 0xD5000000  # bits [31:22] = 1101010100

# Barrier opcodes (when SYSTEM_OP = 0b11)
BARRIER_OP = {
    0b0100: "DSB",     # CRn=0011, op2=100
    0b0101: "DMB",     # CRn=0011, op2=101
    0b0110: "ISB",     # CRn=0011, op2=110
}

# HINT opcodes (when SYSTEM_OP = 0b10)
HINT_OP = {
    0b000: "NOP",      # CRm=0000, op2=000
    0b001: "YIELD",
    0b010: "WFE",
    0b011: "WFI",
    0b100: "SEV",
    0b101: "SEVL",
    0b111: "DGH",      # ARMv8.0-DGH
}

# Common system registers read via MRS / written via MSR
SYSTEM_REGISTERS = {
    # Flags
    (0b011, 0b000, 0b0000, 0b0010, 0b000): "NZCV",
    (0b011, 0b000, 0b0100, 0b0010, 0b000): "DAIF",
    (0b011, 0b000, 0b0100, 0b0100, 0b000): "FPCR",
    (0b011, 0b000, 0b0100, 0b0100, 0b001): "FPSR",
    # Control
    (0b011, 0b000, 0b0001, 0b0000, 0b000): "SCTLR_EL1",
    (0b011, 0b000, 0b0010, 0b0000, 0b000): "TTBR0_EL1",
    (0b011, 0b000, 0b0010, 0b0000, 0b001): "TTBR1_EL1",
    (0b011, 0b000, 0b0010, 0b0000, 0b010): "TCR_EL1",
    (0b011, 0b000, 0b0000, 0b0000, 0b000): "MIDR_EL1",
    (0b011, 0b000, 0b1101, 0b0000, 0b010): "TPIDR_EL0",
    (0b011, 0b000, 0b1101, 0b0000, 0b011): "TPIDRRO_EL0",
    # Thread pointer for Linux userspace TLS
    (0b011, 0b000, 0b1101, 0b0000, 0b100): "TPIDR_EL1",
}


# ===========================================================================
# LOADS AND STORES  (bits [28:25] = x1x0)
# ===========================================================================
# The load/store group is large. The sub-group is selected by bits [31:28].
#   bits [31:30] = size (00=byte, 01=half, 10=word, 11=doubleword)
#   bit 29 = V (0=GPR, 1=SIMD/FP)
#   bit 28 = ?
# We'll enumerate the common forms by mask keys.
#
# Register classes and addressing modes produce many mnemonics, but the
# underlying encoding is regular. Below we key on the pattern that determines
# the mnemonic and let the decoder extract size/Rn/Rt/offset from the fields.

# --- Load/store single register (unscaled/unsigned offset) ----------------
# STRB 00111000 00 imm9 00 Rn Rt
# LDRB 00111000 01 imm9 00 Rn Rt
# STRH 01111000 00 imm9 00 Rn Rt
# LDRH 01111000 01 imm9 00 Rn Rt
# STR  10111000 00 imm9 00 Rn Rt
# LDR  10111000 01 imm9 00 Rn Rt
# STR  11111000 00 imm9 00 Rn Rt (X form)
# LDR  11111000 01 imm9 00 Rn Rt
# The size/op/L bits compose the mnemonic; the addressing bits [11:10]:
#   00 = unscaled (STUR/LDUR), 01 = post-index, 10 = unprivileged (LDTR/STTR),
#   11 = pre-index
LOAD_STORE_SINGLE = {
    (0b00, 0): "STRB",
    (0b00, 1): "LDRB",
    (0b01, 0): "STRH",
    (0b01, 1): "LDRH",
    (0b10, 0): "STR",
    (0b10, 1): "LDR",
    (0b11, 0): "STR",     # doubleword also prints as STR/LDR, not STRD/LDRD
    (0b11, 1): "LDR",
}

# Unsigned-offset form (bits [11:10] = 01, and bit 24 = 1):
#   STRB 00111001 01 imm12 Rn Rt
#   LDRB 00111001 01 imm12 Rn Rt
#   ...
LOAD_STORE_UNSIGNED_OFFSET = {
    (0b00, 0): "STRB",
    (0b00, 1): "LDRB",
    (0b01, 0): "STRH",
    (0b01, 1): "LDRH",
    (0b10, 0): "STR",
    (0b10, 1): "LDR",
    (0b11, 0): "STR",
    (0b11, 1): "LDR",
}

# Addressing mode suffixes for the single-register forms
LOAD_STORE_ADDR_MODE = {
    0b00: "unscaled",       # STUR / LDUR (no writeback)
    0b01: "post-index",     # STR Rt, [Rn], #imm
    0b10: "unprivileged",   # STTR / LDTR
    0b11: "pre-index",      # STR Rt, [Rn, #imm]! 
}

# --- Load/store register pair --------------------------------------------
# STP/LDP: opc 101 0 010 0 ... (bits [29:27] = 101)
# Mask bit 26 = 0 for pair, 1 for single
LOAD_STORE_PAIR = {
    (0, 0): "STP",   # V=0, L=0
    (0, 1): "LDP",   # V=0, L=1
    (1, 0): "STP",   # V=1 → STP/Q form, same mnemonic in integer decoding
    (1, 1): "LDP",
}

# Addressing modes for pair forms (bits [24:23]):
PAIR_ADDR_MODE = {
    0b00: "no-alloc",       # STNP / LDNP
    0b01: "post-index",     # STP Rt1, Rt2, [Rn], #imm
    0b10: "signed-offset",  # STP Rt1, Rt2, [Rn, #imm]
    0b11: "pre-index",      # STP Rt1, Rt2, [Rn, #imm]!
}

# --- Load register (literal) ---------------------------------------------
# opc 011 V 00 imm19 Rt
# opc (bits [31:30]): 00=word, 01=doubleword, 10=sign-ext word, 11=sign-ext X
# Load literal is PC-relative to the *current* instruction.
LDR_LITERAL = {
    (0b00, 0): "LDR",     # LDR Wt, label (word)
    (0b01, 0): "LDR",     # LDR Xt, label (doubleword)
    (0b10, 0): "LDRSW",   # LDRSW Xt, label
    (0b11, 0): "PRFM",    # prefetch literal (rare)
    (0b00, 1): "LDR",     # LDR St, label (SIMD)
    (0b01, 1): "LDR",     # LDR Dt, label
    (0b10, 1): "LDR",     # LDR Qt, label
}

# --- Load/store exclusive, acquire/release -------------------------------
# These are the atomics primitives. Encoding is complex — bit patterns
# differ per operation. Enumerate the common ones by mask.
ATOMIC_OP = {
    # Load exclusive
    0x085F7C00: "LDXR",     # LDXR Wt, [Xn]
    0xC85F7C00: "LDXR",     # LDXR Xt, [Xn]
    # Store exclusive
    0x08007C00: "STXR",     # STXR Ws, Wt, [Xn]
    0xC8007C00: "STXR",     # STXR Ws, Xt, [Xn]
    # Load-acquire
    0x08DFFC00: "LDAR",     # LDAR Wt, [Xn]
    0xC8DFFC00: "LDAR",     # LDAR Xt, [Xn]
    # Store-release
    0x089FFC00: "STLR",     # STLR Wt, [Xn]
    0xC89FFC00: "STLR",     # STLR Xt, [Xn]
    # Byte forms
    0x085FFC00: "LDARB",
    0x08DFFC00: "LDARB",    # dup guard
    0x089FFC00: "STLRB",
}
ATOMIC_MASK = 0xFFFFFC00

# --- Exclusive pair operations -------------------------------------------
EXCLUSIVE_PAIR = {
    0x08407C00: "LDXP",
    0xC8407C00: "LDXP",
    0x08007C00: "STXP",     # dup — resolved by size bits
    0xC8007C00: "STXP",
}


# ===========================================================================
# DATA PROCESSING -- REGISTER  (bits [28:25] = x101)
# ===========================================================================
# Sub-groups selected by bits [28:24]:
#   01010  Logical (shifted register)
#   01011  Add/subtract (shifted register)
#   01100  Add/subtract (extended register)
#   01101  Add/subtract (with carry)
#   11010  Conditional select
#   11011  Conditional compare (register)
#   11100  Conditional compare (immediate)
#   11000  Data processing (2 source) — includes UDIV, SDIV, shifts-variable
#   11001  Data processing (1 source) — RBIT, REV, CLZ, etc.
#   11101  Data processing (3 source) — MADD, MSUB, SMADDL, SMULH, etc.

# --- Logical (shifted register) -------------------------------------------
# sf opc 01010 shift N Rm imm6 Rn Rd
# opc (bits [30:29]): 00=AND, 01=ORR, 10=EOR, 11=ANDS
LOGICAL_REG = {
    0b00: "AND",
    0b01: "ORR",
    0b10: "EOR",
    0b11: "ANDS",
}

# --- Add/subtract (shifted register) --------------------------------------
# sf op S 01011 shift 0 Rm imm6 Rn Rd
# op, S same as ADD_SUB_IMM
ADD_SUB_REG = {
    (0, 0, 0): "ADD",  (1, 0, 0): "ADD",
    (0, 0, 1): "ADDS", (1, 0, 1): "ADDS",
    (0, 1, 0): "SUB",  (1, 1, 0): "SUB",
    (0, 1, 1): "SUBS", (1, 1, 1): "SUBS",
}

# --- Add/subtract (with carry) --------------------------------------------
# sf op S 11010 000 Rm 000000 Rn Rd
# op, S same as above
ADD_SUB_CARRY = {
    (0, 0, 0): "ADC",  (1, 0, 0): "ADC",
    (0, 0, 1): "ADCS", (1, 0, 1): "ADCS",
    (0, 1, 0): "SBC",  (1, 1, 0): "SBC",
    (0, 1, 1): "SBCS", (1, 1, 1): "SBCS",
}

# --- Conditional select ---------------------------------------------------
# sf op S 11010100 Rm cond 00 Rn Rd
# op, S (bits [30:29]) select the operation
COND_SELECT = {
    (0, 0): "CSEL",
    (0, 1): "CSINC",
    (1, 0): "CSINV",
    (1, 1): "CSNEG",
}

# --- Conditional compare (register and immediate) -------------------------
# Register:    sf op S 11010010 Rm cond 0 0 Rn 11111
# Immediate:   sf op S 11010010 imm5 cond 1 0 Rn 11111
# op, S select CCMP vs CCMN and whether flags are negated:
#   op = 0 → CCMP,  op = 1 → CCMN
#   S is part of op2 in the encoding; unify as "CCMP/CCMN" family.
COND_COMPARE = {
    0b0: "CCMP",
    0b1: "CCMN",
}

# --- Data processing (2 source) -------------------------------------------
# sf 0 S 11010110 Rm opcode Rn Rd
# opcode (bits [15:10]):
#   000010 = UDIV
#   000011 = SDIV
#   001000 = LSLV
#   001001 = LSRV
#   001010 = ASRV
#   001011 = RORV
DP_TWO_SOURCE = {
    0b000010: "UDIV",
    0b000011: "SDIV",
    0b001000: "LSLV",
    0b001001: "LSRV",
    0b001010: "ASRV",
    0b001011: "RORV",
}

# --- Data processing (1 source) -------------------------------------------
# sf 1 S 11010110 opcode2 opcode Rn Rd
# opcode (bits [15:10]):
#   000000 = RBIT
#   000001 = REV16
#   000010 = REV32   (or REV on 32-bit sf=0)
#   000011 = REV     (64-bit form)
#   000100 = CLZ
#   000101 = CLS
DP_ONE_SOURCE = {
    0b000000: "RBIT",
    0b000001: "REV16",
    0b000010: "REV32",
    0b000011: "REV",
    0b000100: "CLZ",
    0b000101: "CLS",
}

# --- Data processing (3 source) -------------------------------------------
# sf op54 11011 op31 Rm o0 Ra Rn Rd
# op31 (bits [23:21]) + o0 (bit 15):
#   000,0 = MADD
#   000,1 = MSUB
#   001,0 = SMADDL
#   001,1 = SMSUBL
#   010,0 = SMULH
#   101,0 = UMADDL
#   101,1 = UMSUBL
#   110,0 = UMULH
DP_THREE_SOURCE = {
    (0b000, 0): "MADD",
    (0b000, 1): "MSUB",
    (0b001, 0): "SMADDL",
    (0b001, 1): "SMSUBL",
    (0b010, 0): "SMULH",
    (0b101, 0): "UMADDL",
    (0b101, 1): "UMSUBL",
    (0b110, 0): "UMULH",
}


# ===========================================================================
# REGISTER NAMING HELPERS
# ===========================================================================

def gpr(n, is_64bit=True):
    """Return the mnemonic name for a GPR field, treating 31 as XZR/WZR."""
    if n == 31:
        return "XZR" if is_64bit else "WZR"
    return f"X{n}" if is_64bit else f"W{n}"


def gpr_or_sp(n, is_64bit=True):
    """Same as gpr() but 31 is SP (used where the encoding says 'SP')."""
    if n == 31:
        return "SP"
    return f"X{n}" if is_64bit else f"W{n}"


def simd_reg(n, view="Q"):
    """Return the SIMD register name for view in {Q, D, S, H, B}."""
    return f"{view}{n}"


# ===========================================================================
# SHIFT TYPES (used by shifted-register forms)
# ===========================================================================
SHIFT_TYPES = {
    0b00: "LSL",
    0b01: "LSR",
    0b10: "ASR",
    0b11: "ROR",
}

# Extended-register shift types (used by ADD/SUB extended form)
EXTEND_TYPES = {
    0b000: "UXTB",
    0b001: "UXTH",
    0b010: "UXTW",
    0b011: "UXTX",
    0b100: "SXTB",
    0b101: "SXTH",
    0b110: "SXTW",
    0b111: "SXTX",
}


# ===========================================================================
# Public helpers
# ===========================================================================

__all__ = [
    "CONDITIONS",
    "classify_group",
    # DP immediate
    "PC_REL_ADDR", "PC_REL_ADDR_MASK",
    "ADD_SUB_IMM", "ADD_SUB_IMM_DISCRIM", "ADD_SUB_IMM_TAGGED",
    "LOGICAL_IMM", "MOVE_WIDE_IMM", "BITFIELD", "EXTRACT",
    # Branch / system
    "UNCOND_BRANCH_IMM", "UNCOND_BRANCH_IMM_MASK",
    "COND_BRANCH_IMM", "COND_BRANCH_IMM_MASK",
    "COMPARE_BRANCH", "TEST_BRANCH",
    "BRANCH_REG_OP", "BRANCH_REG_DISCRIM",
    "EXCEPTION_GEN",
    "SYSTEM_OP", "SYSTEM_OP_DISCRIM",
    "BARRIER_OP", "HINT_OP", "SYSTEM_REGISTERS",
    # Loads / stores
    "LOAD_STORE_SINGLE", "LOAD_STORE_UNSIGNED_OFFSET",
    "LOAD_STORE_ADDR_MODE",
    "LOAD_STORE_PAIR", "PAIR_ADDR_MODE",
    "LDR_LITERAL",
    "ATOMIC_OP", "ATOMIC_MASK", "EXCLUSIVE_PAIR",
    # DP register
    "LOGICAL_REG", "ADD_SUB_REG", "ADD_SUB_CARRY",
    "COND_SELECT", "COND_COMPARE",
    "DP_TWO_SOURCE", "DP_ONE_SOURCE", "DP_THREE_SOURCE",
    # Naming / shifts
    "gpr", "gpr_or_sp", "simd_reg",
    "SHIFT_TYPES", "EXTEND_TYPES",
]
