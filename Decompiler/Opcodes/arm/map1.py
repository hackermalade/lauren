"""ARM A32 (32-bit) data-processing, branch, load/store, and system opcodes.

Covers ARMv7-A / ARMv8-A A32 execution state. Does NOT include AArch64
(that's arm64.py) or Thumb-2's 32-bit encodings (those are in thumb2).

Field layout summary for the tables below:

  Data processing      cond 00 I opcode S Rn Rd shifter
                          opcode = bits [24:21]
                          I      = bit  [25]     (0 = register, 1 = immediate)
                          S      = bit  [20]     (set flags)
  Multiply             cond 0000 00AS Rd Rs 1001 Rm   (MUL/MLA)
                       cond 0000 1x0S RdHi RdLo Rs 1001 Rm  (long)
  Load/store (single)  cond 01 I P U B W L Rn Rd offset
  Load/store (half)    cond 000 P U I W L Rn Rd imm_hi 1 S H 1 imm_lo
  LDM/STM              cond 100 P U S W L Rn reglist
  Branch               cond 101 L imm24
  Coprocessor / SWI    cond 1110 / 1111 ...
  Unconditional (v8)   cond 1111 ...
"""

# ---------------------------------------------------------------------------
# Condition field (bits [31:28])
# ---------------------------------------------------------------------------
# Entry 0xF is unconditional in ARMv8+. In ARMv7 and earlier it was "NV"
# (never-execute). Any decoder targeting v8+ must route 0xF through
# UNCONDITIONAL_EXT below, not through this table.
CONDITIONS = (
    "EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC",
    "HI", "LS", "GE", "LT", "GT", "LE", "", "U",
)

# ARMv8 aliases — HS == CS, LO == CC. Emitted by some disassemblers.
CONDITION_ALIASES = {
    "CS": "HS",
    "CC": "LO",
}

# ---------------------------------------------------------------------------
# Data-processing opcode (bits [24:21])
# ---------------------------------------------------------------------------
# Two-operand instructions (TST/TEQ/CMP/CMN/MOV/MVN) don't write Rd —
# for those, the Rd field must be 0 in a well-formed instruction. The
# decoder should enforce or at least warn.
DATA_PROCESSING = {
    0x0: "AND",
    0x1: "EOR",
    0x2: "SUB",
    0x3: "RSB",
    0x4: "ADD",
    0x5: "ADC",
    0x6: "SBC",
    0x7: "RSC",
    0x8: "TST",   # 2-op
    0x9: "TEQ",   # 2-op
    0xA: "CMP",   # 2-op
    0xB: "CMN",   # 2-op
    0xC: "ORR",
    0xD: "MOV",   # 2-op (Rn must be 0)
    0xE: "BIC",
    0xF: "MVN",   # 2-op (Rn must be 0)
}

DATA_PROCESSING_TWO_OP = {"TST", "TEQ", "CMP", "CMN", "MOV", "MVN"}

# ---------------------------------------------------------------------------
# Barrel shifter (bits [6:5] when the shifter is present)
# ---------------------------------------------------------------------------
# Immediate form (bit 4 = 0): shift amount in bits [11:7]
#   - shift type = 0b00 (LSL) with imm5 = 0 → no shift
#   - shift type = 0b11 (ROR) with imm5 = 0 → RRX (rotate right extended)
# Register form (bit 4 = 1, bit 7 = 0): Rs in bits [11:8]
SHIFTER_TYPES = {
    0b00: "LSL",
    0b01: "LSR",
    0b10: "ASR",
    0b11: "ROR",
}

# Special encodings for immediate form
SHIFTER_SPECIAL = {
    (0b00, 0):  None,     # LSL #0 → no shift
    (0b11, 0):  "RRX",    # ROR #0 → RRX
}

# ---------------------------------------------------------------------------
# Single-word / byte load-store (bits [27:26] = 01)
# ---------------------------------------------------------------------------
# bit 25 (I):  0 = register offset, 1 = immediate offset (or shifted reg on ARMv7)
# bit 24 (P):  0 = post-indexed, 1 = pre-indexed
# bit 23 (U):  0 = subtract, 1 = add
# bit 22 (B):  0 = word, 1 = byte
# bit 21 (W):  0 = no writeback, 1 = writeback
# bit 20 (L):  0 = store, 1 = load
LOAD_STORE_BITS = {
    "P": 24, "U": 23, "B": 22, "W": 21, "L": 20, "I": 25,
}

def load_store_mnemonic(P, U, B, L):
    """Compose the mnemonic for a single data transfer (no S suffix)."""
    op = "LDR" if L else "STR"
    if B:
        op += "B"
    return op


# ARMv7 also encodes LDRBT / LDRT / STRBT / STRT (unprivileged) when P=0, W=1.
def load_store_unprivileged(P, U, B, L, W):
    """Return True if this encoding selects the unprivileged (T) variant."""
    return (P == 0) and (W == 1)


# ---------------------------------------------------------------------------
# Halfword / signed-byte load-store (bits [7:4] = 1SH1)
# ---------------------------------------------------------------------------
# bit 20 (L):  0 = store, 1 = load
# bits [6:5] (S, H): select the operation
#   SH = 01 → H  (unsigned halfword)
#   SH = 10 → SB (signed byte, load only)
#   SH = 11 → SH (signed halfword, load only)
#   SH = 00 → MUL/swap space (see below)
HALFWORD_TRANSFERS = {
    (0, 0b01): "STRH",
    (1, 0b01): "LDRH",
    (1, 0b10): "LDRSB",
    (1, 0b11): "LDRSH",
}

# ---------------------------------------------------------------------------
# Multiply (bits [27:22] = 000000 or 000001 / 0001xx)
# ---------------------------------------------------------------------------
# Short form (bits [27:22] = 000000 / 000001):
#   A (bit 21): 0 = MUL, 1 = MLA
#   S (bit 20): set flags
# Long form (bits [27:23] = 00001):
#   bit 22: 0 = unsigned (UMULL/UMLAL), 1 = signed (SMULL/SMLAL)
#   bit 21: 0 = xMULL, 1 = xMLAL
MULTIPLY_SHORT = {
    0b0: "MUL",
    0b1: "MLA",
}
MULTIPLY_LONG = {
    (0b0, 0b0): "UMULL",
    (0b0, 0b1): "UMLAL",
    (0b1, 0b0): "SMULL",
    (0b1, 0b1): "SMLAL",
}

# ARMv5TE+ DSP extensions occupy the same space — match with care.
# SMLAxy, SMLALxy, SMLAWy, SMULxy, SMULWy, SMLALbb/bt/tb/tt, etc.
# Those require the S-bit-like encoding in bits [7:5]. Not enumerated
# here; add a `DSP_MULTIPLY` table when you decide to support them.

# ARMv7 also has UDIV / SDIV in this space (bits [27:20] = 0111 0001 /
# 0111 0001 with bit 21 selecting the op). Add when ARMv7 support is
# finalized.

# ---------------------------------------------------------------------------
# Load/store multiple (bits [27:25] = 100)
# ---------------------------------------------------------------------------
# bit 24 (P): pre / post
# bit 23 (U): increment / decrement
# bit 22 (S): S-bit (PSR / user-bank transfer)
# bit 21 (W): writeback
# bit 20 (L): load / store
# Addressing mode = (P, U):
LDM_STM_MODES = {
    (0, 0): "DA",   # Decrement After
    (0, 1): "IA",   # Increment After  (LDM/STM default)
    (1, 0): "DB",   # Decrement Before (PUSH default)
    (1, 1): "IB",   # Increment Before
}

# Stack mnemonic aliases (A32 uses a full-descending stack by convention)
#   PUSH  ≡ STMDB SP!, reglist  →  cond 100 1 0 0 1 0 1101 reglist
#   POP   ≡ LDMIA SP!, reglist  →  cond 100 0 1 0 0 1 1101 reglist
STACK_ALIASES = {
    ("STM", "DB", True,  "sp"): "PUSH",
    ("LDM", "IA", False, "sp"): "POP",
}

# ---------------------------------------------------------------------------
# System / privileged (bits [27:24])
# ---------------------------------------------------------------------------
# MRS:  cond 0001 0R00 1111 Rd  0000 0000 0000       R selects SPSR/CPSR
# MSR:  cond 0001 0R10 1111 mask 0000 0000 0000 Rm    (register form)
#       cond 0011 0R10 1111 mask imm8 0000 1111 imm4 (immediate form, ARMv7+)
SYSTEM_OP = {
    0b0001: "MRS_MSR",
    0b0011: "MSR_IMM",
    0b1111: "SVC",     # formerly SWI; same encoding
}

# PSR field masks for MSR (bits [19:16] of the register form)
PSR_FIELD_MASK = {
    0b0001: "c",    # control field (I/F/T)
    0b0010: "x",    # extension (not used)
    0b0100: "s",    # status
    0b1000: "f",    # flags
}

# ---------------------------------------------------------------------------
# BKPT (ARMv5+) and other trap-space instructions
# ---------------------------------------------------------------------------
# BKPT is unconditional in effect; encoded with cond = 1110
BKPT_ENCODING = 0xE1200070
BKPT_MASK     = 0xFFF000F0

# ---------------------------------------------------------------------------
# Branch (bits [27:25] = 101)
# ---------------------------------------------------------------------------
# bit 24 (L): 0 = B, 1 = BL
# imm24 is sign-extended, left-shifted by 2, added to PC+8
BRANCH_LINK = {
    0b0: "B",
    0b1: "BL",
}

# Conditional branch — condition field is meaningful (0..13)
BRANCH_CONDITIONS = CONDITIONS[:14]

# ---------------------------------------------------------------------------
# ARMv8 unconditional instruction space (cond field = 1111)
# ---------------------------------------------------------------------------
# Only a subset is listed. These appear when CONDITION == 0b1111.
UNCONDITIONAL_EXT = {
    0b0000: "CPS / SETEND / other v6 space",   # bits [27:20] refine
    0b0001: "CPS",
    0b0010: "SETEND / other",
    0b0100: "PLD / PLI",                       # bits [24:20] refine: 01=PLD 00=PLI
    0b0101: "PLD / PLI",                       # register-offset form
    0b0110: "HINT / other",
    0b1010: "BLX (immediate)",
    0b1011: "BLX (immediate)",
}

# BLX immediate: bits [27:25] = 101, bit 24 = H. Target = PC+8 + sign_ext(imm24<<2 | H<<1)
BLX_IMMEDIATE_BITS = {
    "H": 24,
    "imm24": (23, 0),
}

# PLD / PLI (load = 0 → PLI? actually: bit 22 selects; see A32 manual)
#   PLD: cond 1111 0101 U101 Rn 1111 offset  (U=add, offset in bits [11:0])
#   PLI: cond 1111 0100 U101 Rn 1111 offset
PLD_BITS = {"U": 23, "Rn": (19, 16), "offset": (11, 0)}

# ---------------------------------------------------------------------------
# Thumb-1 conditional branches (16-bit, 0xD000..0xDEFF)
# ---------------------------------------------------------------------------
THUMB_CONDITIONAL_BRANCHES = {
    0x0: "BEQ",
    0x1: "BNE",
    0x2: "BCS",
    0x3: "BCC",
    0x4: "BMI",
    0x5: "BPL",
    0x6: "BVS",
    0x7: "BVC",
    0x8: "BHI",
    0x9: "BLS",
    0xA: "BGE",
    0xB: "BLT",
    0xC: "BGT",
    0xD: "BLE",
    # 0xE is UDF (permanently undefined) on ARMv6+; SWI on ARMv4/5 Thumb
    # 0xF is the start of Thumb-2's 32-bit encoding space — not a branch
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def data_processing_mnemonic(opcode, set_flags):
    """Compose the full mnemonic including the optional S suffix."""
    base = DATA_PROCESSING.get(opcode)
    if base is None:
        return None
    if set_flags and base not in DATA_PROCESSING_TWO_OP:
        return base + "S"
    # Two-op instructions always set flags — S is implicit, not written
    return base


def condition_suffix(cond):
    """Return the condition suffix ('' for AL/0xE)."""
    if cond == 0xE:
        return ""
    return CONDITIONS[cond]


def load_store_mnemonic_full(P, U, B, L, W):
    """Return (mnemonic, addressing_mode) for a single transfer."""
    base = load_store_mnemonic(P, U, B, L)
    if load_store_unprivileged(P, U, B, L, W):
        return base + "T", "post-index"
    return base, ("pre-index" if P else "post-index")


__all__ = [
    "CONDITIONS", "CONDITION_ALIASES",
    "DATA_PROCESSING", "DATA_PROCESSING_TWO_OP",
    "SHIFTER_TYPES", "SHIFTER_SPECIAL",
    "LOAD_STORE_BITS", "load_store_mnemonic", "load_store_unprivileged",
    "HALFWORD_TRANSFERS",
    "MULTIPLY_SHORT", "MULTIPLY_LONG",
    "LDM_STM_MODES", "STACK_ALIASES",
    "SYSTEM_OP", "PSR_FIELD_MASK",
    "BKPT_ENCODING", "BKPT_MASK",
    "BRANCH_LINK", "BRANCH_CONDITIONS",
    "UNCONDITIONAL_EXT", "BLX_IMMEDIATE_BITS", "PLD_BITS",
    "THUMB_CONDITIONAL_BRANCHES",
    "data_processing_mnemonic", "condition_suffix", "load_store_mnemonic_full",
]
