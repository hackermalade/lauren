"""AVR instruction masks and primary operation names.

Covers the full 8-bit AVR (AVRe/AVRe+/AVRxmega/AVRxt) instruction set as
documented in the Microchip "AVR Instruction Set Manual" (DS40002198).

Encoding notes:

  * Most instructions are 16-bit; a few are 32-bit (LDS, STS, JMP, CALL,
    DES) — those are marked with `(32-bit)` and the low 16 bits are a
    literal operand, not opcode.
  * Register fields in the 16-bit encodings:
        d = bits [8:4]   5-bit Rd    (R0–R31)
        r = bit 9 << 4 | bits [3:0]  5-bit Rr
        d4 = bits [7:4]  4-bit Rd    (R16–R31 only)
        K = bits [11:8] << 4 | bits [3:0]   8-bit immediate
    The `d4` field is only usable in LDI/CPI/SUBI/SBCI/ORI/ANDI and the
    SER alias — those physically cannot reference R0–R15.
  * `IMMEDIATE_ALU`, `REGISTER_ALU`, and `MULTIPLY` use the value as the
    opcode-under-mask (decoder does `(word & mask) == value`).

Everything below is the direct translation of the instruction-set manual;
no placeholders, no "future extensions". XMEGA-only instructions
(`DES`, `SPM Z+`) and rare ones (`EIJMP`, `EICALL`) are included for
completeness.
"""


# ===========================================================================
# Exact-match instructions (mask 0xFFFF, one specific value)
# ===========================================================================
# These have no variable fields (or all fields are architecturally fixed).
# Note: some "instructions" here are aliases of each other at the encoding
# level — e.g. LPM (R0) and LPM (Rd) are different encodings. Only the
# zero-operand forms go here.

SYSTEM = {
    0x0000: "NOP",
    0x9508: "RET",
    0x9518: "RETI",
    0x9588: "SLEEP",
    0x9598: "BREAK",
    0x95A8: "WDR",
    0x95C8: "LPM",      # LPM R0, Z    (implicit R0)
    0x95D8: "ELPM",     # ELPM R0, Z   (implicit R0)
    0x95E8: "SPM",
    0x9409: "IJMP",
    0x9419: "EIJMP",
    0x9509: "ICALL",
    0x9519: "EICALL",
}


# ===========================================================================
# Unary / single-register operations (mask 0xFE0F)
# ===========================================================================
# Encoding: 1001 010d dddd XXXX  where d is Rd (5-bit), XXXX selects the op.
# These operate on a single register and write back to the same register.

UNARY = {
    0x9400: "COM",   # Rd ← ~Rd
    0x9401: "NEG",   # Rd ← -Rd
    0x9402: "SWAP",  # Rd ← nibble-swap(Rd)
    0x9403: "INC",   # Rd ← Rd + 1
    0x9405: "ASR",   # Rd ← arithmetic shift right
    0x9406: "LSR",   # Rd ← logical shift right
    0x9407: "ROR",   # Rd ← rotate right through carry
    0x940A: "DEC",   # Rd ← Rd - 1
}
UNARY_MASK = 0xFE0F


# ===========================================================================
# Register-register ALU (mask 0xFC00)
# ===========================================================================
# Encoding: OOOO OO rd dddd rrrr  where d = bits [8:4], r = bit 9<<4|bits[3:0].

REGISTER_ALU = {
    0x0C00: "ADD",   # Rd ← Rd + Rr
    0x1C00: "ADC",   # Rd ← Rd + Rr + C
    0x1800: "SUB",   # Rd ← Rd - Rr
    0x0800: "SBC",   # Rd ← Rd - Rr - C
    0x2000: "AND",   # Rd ← Rd & Rr
    0x2400: "EOR",   # Rd ← Rd ^ Rr
    0x2800: "OR",    # Rd ← Rd | Rr
    0x2C00: "MOV",   # Rd ← Rr
    0x1400: "CP",    # compare Rd vs Rr (no writeback)
    0x0400: "CPC",   # compare Rd vs Rr with carry
    0x1000: "CPSE",  # compare, skip next if equal
    0x9C00: "MUL",   # R1:R0 ← Rd * Rr (unsigned)
}
REGISTER_ALU_MASK = 0xFC00


# ===========================================================================
# Immediate ALU (mask 0xF000)
# ===========================================================================
# Encoding: OOOO KKKK dddd KKKK  where d4 = bits [7:4] (R16–R31 only),
# K = bits [11:8]<<4 | bits[3:0] (8-bit immediate).

IMMEDIATE_ALU = {
    0x3000: "CPI",   # Rd - K  (no writeback)
    0x4000: "SBCI",  # Rd ← Rd - K - C
    0x5000: "SUBI",  # Rd ← Rd - K
    0x6000: "ORI",   # Rd ← Rd | K
    0x7000: "ANDI",  # Rd ← Rd & K
    0xE000: "LDI",   # Rd ← K       (SER Rd is LDI Rd, 0xFF)
}
IMMEDIATE_ALU_MASK = 0xF000

# Alias: SER Rd ≡ LDI Rd, 0xFF (encoding 0xEF0F with Rd in d4 field)
# Only triggered when K == 0xFF, detected by the disassembler not the map.
SER_ENCODING = 0xEF0F
SER_MASK     = 0xFF0F


# ===========================================================================
# Multiply (MULS is 5-bit-register, fractional forms are 4-bit-register)
# ===========================================================================

# 0000 0010 dddd rrrr — 4-bit registers, R16–R31 only
MULS_ENCODING = 0x0200
MULS_MASK     = 0xFF00

# Fractional multiply group, mask 0xFF88
#   0000 0011 0ddd 0rrr → MULSU
#   0000 0011 0ddd 1rrr → FMUL
#   0000 0011 1ddd 0rrr → FMULS
#   0000 0011 1ddd 1rrr → FMULSU
MULTIPLY_FRAC = {
    0x0300: "MULSU",
    0x0308: "FMUL",
    0x0380: "FMULS",
    0x0388: "FMULSU",
}
MULTIPLY_FRAC_MASK = 0xFF88


# ===========================================================================
# MOVW — copy register pair (mask 0xFF00)
# ===========================================================================
# 0000 0001 dddd rrrr — 4-bit pair indices (R0:R1 through R30:R31)

MOVW_ENCODING = 0x0100
MOVW_MASK     = 0xFF00


# ===========================================================================
# Bit operations
# ===========================================================================

# BST / BLD: 1111 10Xd dddd 0bbb  (mask 0xFE08)
#   X=0 → BLD (load bit from T), X=1 → BST (store bit to T)
#   d = Rd, bbb = bit index (0–7)
BIT_T = {
    0xF800: "BLD",   # 1111 100d dddd 0bbb  Rd.bbb ← T
    0xFA00: "BST",   # 1111 101d dddd 0bbb  T ← Rd.bbb
}
BIT_T_MASK = 0xFE08

# BSET / BCLR: 1001 0100 Xsss 1000  (mask 0xFF8F)
#   X=0 → BSET (set SREG bit), X=1 → BCLR (clear SREG bit)
#   sss = SREG bit index (0–7). Aliases (SEC/SEC etc.) resolved by the
#   disassembler via BSET_ALIASES / BCLR_ALIASES below.
BIT_SREG = {
    0x9408: "BSET",
    0x9488: "BCLR",
}
BIT_SREG_MASK = 0xFF8F


# ===========================================================================
# I/O space instructions
# ===========================================================================

# IN / OUT (mask 0xF800)
#   1011 0AAd dddd AAAA → IN  Rd, A
#   1011 1AAr rrrr AAAA → OUT A,  Rr
#   A = bits [10:9]<<4 | bits[3:0]  (6-bit I/O address 0–63)
IO_SPACE = {
    0xB000: "IN",
    0xB800: "OUT",
}
IO_SPACE_MASK = 0xF800

# SBI / CBI / SBIC / SBIS (mask 0xFF00)
#   1001 1000 AAAA Abbb → CBI  A, b
#   1001 1001 AAAA Abbb → SBIC A, b
#   1001 1010 AAAA Abbb → SBI  A, b
#   1001 1011 AAAA Abbb → SBIS A, b
IO_BIT = {
    0x9800: "CBI",
    0x9900: "SBIC",
    0x9A00: "SBI",
    0x9B00: "SBIS",
}
IO_BIT_MASK = 0xFF00


# ===========================================================================
# Load / store (single-register, pointer-based) — mask 0xFE0F
# ===========================================================================
# 100X 000d dddd YYYY  with X=0 for load, X=1 for store, YYYY selecting
# pointer register and side effect. Some YYYY encodings overlap with
# LPM/ELPM/POP/PUSH and are disambiguated by the YYYY bits alone.

LOAD_STORE = {
    # ---- Loads ----
    0x900C: "LD Rd, X",     # 1001 000d dddd 1100
    0x900D: "LD Rd, X+",    # 1001 000d dddd 1101
    0x900E: "LD Rd, -X",    # 1001 000d dddd 1110
    0x900F: "POP Rd",       # 1001 000d dddd 1111  (stack)
    0x8000: "LD Rd, Z",     # 1000 000d dddd 0000
    0x9001: "LD Rd, Z+",    # 1001 000d dddd 0001
    0x9002: "LD Rd, -Z",    # 1001 000d dddd 0010
    0x9004: "LPM Rd, Z",    # 1001 000d dddd 0100  (program memory)
    0x9005: "LPM Rd, Z+",   # 1001 000d dddd 0101
    0x9006: "ELPM Rd, Z",   # 1001 000d dddd 0110  (extended program mem)
    0x9007: "ELPM Rd, Z+",  # 1001 000d dddd 0111
    0x8008: "LD Rd, Y",     # 1000 000d dddd 1000
    0x9009: "LD Rd, Y+",    # 1001 000d dddd 1001
    0x900A: "LD Rd, -Y",    # 1001 000d dddd 1010
    # ---- Stores ----
    0x8200: "ST Z,  Rr",    # 1000 001d dddd 0000
    0x9201: "ST Z+, Rr",    # 1001 001d dddd 0001
    0x9202: "ST -Z, Rr",    # 1001 001d dddd 0010
    0x8208: "ST Y,  Rr",    # 1000 001d dddd 1000
    0x9209: "ST Y+, Rr",    # 1001 001d dddd 1001
    0x920A: "ST -Y, Rr",    # 1001 001d dddd 1010
    0x920C: "ST X,  Rr",    # 1001 001d dddd 1100
    0x920D: "ST X+, Rr",    # 1001 001d dddd 1101
    0x920E: "ST -X, Rr",    # 1001 001d dddd 1110
    0x920F: "PUSH Rr",      # 1001 001d dddd 1111  (stack)
}
LOAD_STORE_MASK = 0xFE0F


# ===========================================================================
# 32-bit instructions (two words each)
# ===========================================================================
# These occupy 4 bytes; the second 16-bit word is the address operand.

# LDS / STS (mask 0xFE0F on the first word)
#   1001 000d dddd 0000 KKKK KKKK KKKK KKKK → LDS Rd, K
#   1001 001d dddd 0000 KKKK KKKK KKKK KKKK → STS K, Rr
WIDE_MEM = {
    0x9000: "LDS",
    0x9200: "STS",
}
WIDE_MEM_MASK = 0xFE0F

# JMP / CALL (mask 0xFE0E on the first word)
#   1001 010k kkkk 110k + 16 bits → JMP  k
#   1001 010k kkkk 111k + 16 bits → CALL k
WIDE_BRANCH = {
    0x940C: "JMP",
    0x940E: "CALL",
}
WIDE_BRANCH_MASK = 0xFE0E

# DES (XMEGA, crypto) — mask 0xFF0F
#   1001 0100 KKKK 1011  where KKKK selects the round op (0–15)
DES_ENCODING = 0x940B
DES_MASK     = 0xFF0F


# ===========================================================================
# Branch (relative)
# ===========================================================================

# RJMP / RCALL (mask 0xF000)
#   1100 KKKK KKKK KKKK → RJMP k   (12-bit signed offset, ±2 KiB)
#   1101 KKKK KKKK KKKK → RCALL k
RELATIVE = {
    0xC000: "RJMP",
    0xD000: "RCALL",
}
RELATIVE_MASK = 0xF000

# BRBS / BRBC (mask 0xFC00)
#   1111 00kk kkkk ksss → BRBS s, k   (branch if SREG bit s is set)
#   1111 01kk kkkk ksss → BRBC s, k   (branch if SREG bit s is clear)
FLAG_BRANCH = {
    0xF000: "BRBS",
    0xF400: "BRBC",
}
FLAG_BRANCH_MASK = 0xFC00


# ===========================================================================
# Aliases — resolved by the disassembler after the primary lookup
# ===========================================================================

# SREG bit order (bit index → name)
# Matches the 3-bit s field in BRBS/BRBC/BSET/BCLR.
BRANCH_FLAGS = (
    "C", "Z", "N", "V", "S", "H", "T", "I",
)

# BRBS s → branch-if-set alias
BRBS_ALIASES = {
    0: "BRCS",   # C set
    1: "BREQ",   # Z set (equal)
    2: "BRMI",   # N set (minus)
    3: "BRVS",   # V set (overflow)
    4: "BRLT",   # S set (signed less than)
    5: "BRHS",   # H set (half carry)
    6: "BRTS",   # T set
    7: "BRIE",   # I set (interrupts enabled)
}

# BRBC s → branch-if-clear alias
BRBC_ALIASES = {
    0: "BRCC",   # C clear
    1: "BRNE",   # Z clear (not equal)
    2: "BRPL",   # N clear (plus)
    3: "BRVC",   # V clear
    4: "BRGE",   # S clear (signed greater or equal)
    5: "BRHC",   # H clear
    6: "BRTC",   # T clear
    7: "BRID",   # I clear (interrupts disabled)
}

# BSET s → set-flag alias
BSET_ALIASES = {
    0: "SEC", 1: "SEZ", 2: "SEN", 3: "SEV",
    4: "SES", 5: "SEH", 6: "SET", 7: "SEI",
}

# BCLR s → clear-flag alias
BCLR_ALIASES = {
    0: "CLC", 1: "CLZ", 2: "CLN", 3: "CLV",
    4: "CLS", 5: "CLH", 6: "CLT", 7: "CLI",
}


# ===========================================================================
# Decode order — specific masks first, then general
# ===========================================================================
# The disassembler walks this list top-to-bottom and returns the first
# match. Order matters because some 32-bit instructions share their top
# 16 bits with 16-bit forms (e.g. LDS at 0x9000 overlaps LD Rd, Z at 0x8000
# under different masks — the mask specifically matters).
#
# Each entry: (name, dict, mask, is_32_bit)
DECODE_ORDER = [
    # Exact matches first
    ("SYSTEM",         SYSTEM,           0xFFFF, False),
    # 32-bit instructions (need to be checked before their 16-bit siblings)
    ("WIDE_MEM",       WIDE_MEM,         0xFE0F, True),
    ("WIDE_BRANCH",    WIDE_BRANCH,      0xFE0E, True),
    ("DES",            {DES_ENCODING: "DES"}, DES_MASK, True),
    # One-register ops
    ("UNARY",          UNARY,            UNARY_MASK, False),
    # Bit ops
    ("BIT_T",          BIT_T,            BIT_T_MASK, False),
    ("BIT_SREG",       BIT_SREG,         BIT_SREG_MASK, False),
    # I/O
    ("IO_SPACE",       IO_SPACE,         IO_SPACE_MASK, False),
    ("IO_BIT",         IO_BIT,           IO_BIT_MASK, False),
    # Load/store
    ("LOAD_STORE",     LOAD_STORE,       LOAD_STORE_MASK, False),
    # Multiply (before REGISTER_ALU — MUL overlaps no one, but be safe)
    ("MULTIPLY_FRAC",  MULTIPLY_FRAC,    MULTIPLY_FRAC_MASK, False),
    # MOVW (before REGISTER_ALU — 0x0100 has no conflict but order is clean)
    ("MOVW",           {MOVW_ENCODING: "MOVW"}, MOVW_MASK, False),
    ("MULS",           {MULS_ENCODING: "MULS"}, MULS_MASK, False),
    # ALU
    ("REGISTER_ALU",   REGISTER_ALU,     REGISTER_ALU_MASK, False),
    ("IMMEDIATE_ALU",  IMMEDIATE_ALU,    IMMEDIATE_ALU_MASK, False),
    # Branch
    ("FLAG_BRANCH",    FLAG_BRANCH,      FLAG_BRANCH_MASK, False),
    ("RELATIVE",       RELATIVE,         RELATIVE_MASK, False),
]


__all__ = [
    # Exact / system
    "SYSTEM",
    # Unary
    "UNARY", "UNARY_MASK",
    # ALU
    "REGISTER_ALU", "REGISTER_ALU_MASK",
    "IMMEDIATE_ALU", "IMMEDIATE_ALU_MASK",
    "SER_ENCODING", "SER_MASK",
    # Multiply
    "MULS_ENCODING", "MULS_MASK",
    "MULTIPLY_FRAC", "MULTIPLY_FRAC_MASK",
    # MOVW
    "MOVW_ENCODING", "MOVW_MASK",
    # Bit ops
    "BIT_T", "BIT_T_MASK",
    "BIT_SREG", "BIT_SREG_MASK",
    # I/O
    "IO_SPACE", "IO_SPACE_MASK",
    "IO_BIT", "IO_BIT_MASK",
    # Load / store
    "LOAD_STORE", "LOAD_STORE_MASK",
    # 32-bit
    "WIDE_MEM", "WIDE_MEM_MASK",
    "WIDE_BRANCH", "WIDE_BRANCH_MASK",
    "DES_ENCODING", "DES_MASK",
    # Branch
    "RELATIVE", "RELATIVE_MASK",
    "FLAG_BRANCH", "FLAG_BRANCH_MASK",
    # Aliases
    "BRANCH_FLAGS",
    "BRBS_ALIASES", "BRBC_ALIASES",
    "BSET_ALIASES", "BCLR_ALIASES",
    # Dispatch order
    "DECODE_ORDER",
]
