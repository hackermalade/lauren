"""Custom AArch64 encoder dispatch for Lauren's decoder.

The map1 tables are raw bit-field definitions. This module implements the
hierarchical dispatch that turns a 32-bit instruction word into a mnemonic:

    1. classify_group() picks the top-level encoding group.
    2. We extract the sub-field bits within that group.
    3. The sub-field is looked up in the appropriate map1 dict.

Mask bugs in map1 (deliberately worked around here, not in map1, so
existing code that imports map1 directly stays untouched):

  * PC_REL_ADDR_MASK = 0x1F000000 excludes bit 31, which is the op field
    distinguishing ADR (bit 31 = 0) from ADRP (bit 31 = 1). We test bit 31
    separately.

  * UNCOND_BRANCH_IMM_MASK = 0x7C000000 excludes bit 31, which is the op
    field distinguishing B (bit 31 = 0) from BL (bit 31 = 1). We test bit
    31 separately.

  * SYSTEM_OP's op0 categories don't match the ARM ARM. Barriers and hints
    are in op0 = 00 with op1 = 011, CRn = 0010/0011, not op0 = 11/10. We
    dispatch on op1 and CRn directly.

  * COND_SELECT keyed by (op, S) really means (op, o2): bit 30 and bit 10,
    not bit 30 and bit 29. S is always 0 for CSEL/CSINC/CSINV/CSNEG. We
    extract (op30, bit 10) as the key.

  * LOAD_STORE_SINGLE / LOAD_STORE_UNSIGNED_OFFSET only cover store and
    zero-extended load (opc = 00 / 01). Sign-extended loads (opc = 10 / 11
    → LDRSB / LDRSH / LDRSW and LDUR variants) are composed inline here.
"""

from .map1 import (
    # Group classifier + conditions
    CONDITIONS, classify_group,
    # DP-IMM
    PC_REL_ADDR, PC_REL_ADDR_MASK,
    ADD_SUB_IMM, ADD_SUB_IMM_DISCRIM, ADD_SUB_IMM_TAGGED,
    LOGICAL_IMM, MOVE_WIDE_IMM, BITFIELD, EXTRACT,
    # Branch / system
    UNCOND_BRANCH_IMM, UNCOND_BRANCH_IMM_MASK,
    COND_BRANCH_IMM, COND_BRANCH_IMM_MASK,
    COMPARE_BRANCH, TEST_BRANCH,
    BRANCH_REG_OP, BRANCH_REG_DISCRIM,
    EXCEPTION_GEN, SYSTEM_OP, SYSTEM_OP_DISCRIM,
    BARRIER_OP, HINT_OP, SYSTEM_REGISTERS,
    # Load / store
    LOAD_STORE_SINGLE, LOAD_STORE_UNSIGNED_OFFSET,
    LOAD_STORE_ADDR_MODE, LOAD_STORE_PAIR, PAIR_ADDR_MODE,
    LDR_LITERAL, ATOMIC_OP, ATOMIC_MASK, EXCLUSIVE_PAIR,
    # DP-REG
    LOGICAL_REG, ADD_SUB_REG, ADD_SUB_CARRY,
    COND_SELECT, COND_COMPARE,
    DP_TWO_SOURCE, DP_ONE_SOURCE, DP_THREE_SOURCE,
    # Helpers
    gpr, gpr_or_sp, simd_reg,
    SHIFT_TYPES, EXTEND_TYPES,
)


# ---------------------------------------------------------------------------
# sign_extend — map1 doesn't provide it; the disassembler will want it for
# immediate operands and branch offsets.
# ---------------------------------------------------------------------------

def sign_extend(value, bits):
    """Reinterpret `value` as a `bits`-wide signed integer.

    Example: sign_extend(0xFFF, 12) == -1
             sign_extend(0x7FF, 12) == 2047
    """
    if bits <= 0:
        return 0
    mask = (1 << bits) - 1
    value &= mask
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def name_for_opcode(opcode):
    """Return the mnemonic for a 32-bit AArch64 instruction word, or None."""
    group = classify_group(opcode)
    if group is None:
        return None
    if group == "DP-IMM":
        return _decode_dp_imm(opcode)
    if group == "BRANCH":
        return _decode_branch(opcode)
    if group == "LOAD-STORE":
        return _decode_load_store(opcode)
    if group == "DP-REG":
        return _decode_dp_reg(opcode)
    # DP-SIMD-FP is not covered by these tables — caller routes elsewhere
    return None


# ---------------------------------------------------------------------------
# DP-IMM
# ---------------------------------------------------------------------------

def _decode_dp_imm(opcode):
    # PC-relative: bits [28:24] = 10000 (mask 0x1F000000).
    # Bit 31 = op (0 = ADR, 1 = ADRP). map1's PC_REL_ADDR_MASK doesn't
    # include bit 31, so we test it separately.
    if (opcode & 0x1F000000) == 0x10000000:
        return "ADRP" if (opcode & 0x80000000) else "ADR"

    sub = (opcode >> 23) & 0x7

    # Add/subtract (immediate): bits [28:23] = 100010
    if sub == 0b010:
        sf = (opcode >> 31) & 1
        op = (opcode >> 30) & 1
        S = (opcode >> 29) & 1
        return ADD_SUB_IMM.get((sf, op, S))

    # Add/sub with tags (ARMv8.5 MTE): bits [28:23] = 100011
    if sub == 0b011:
        sf = (opcode >> 31) & 1
        op = (opcode >> 30) & 1
        S = (opcode >> 29) & 1
        return ADD_SUB_IMM_TAGGED.get((sf, op, S))

    # Logical (immediate): bits [28:23] = 100100
    if sub == 0b100:
        opc = (opcode >> 29) & 0x3
        return LOGICAL_IMM.get(opc)

    # Move wide: bits [28:23] = 100101
    if sub == 0b101:
        opc = (opcode >> 29) & 0x3
        return MOVE_WIDE_IMM.get(opc)

    # Bitfield: bits [28:23] = 100110
    if sub == 0b110:
        opc = (opcode >> 29) & 0x3
        return BITFIELD.get(opc)

    # Extract: bits [28:23] = 100111
    if sub == 0b111:
        # Both sf=0 and sf=1 forms map to "EXTR". mask 0x7F800000 covers
        # bits [30:23], which is 100111 for both — sf (bit 31) and N (bit
        # 22) are both allowed to vary.
        if (opcode & 0x7F800000) == 0x13800000:
            return "EXTR"
    return None


# ---------------------------------------------------------------------------
# Branch / system
# ---------------------------------------------------------------------------

def _decode_branch(opcode):
    # Unconditional branch (immediate).
    # map1's UNCOND_BRANCH_IMM_MASK = 0x7C000000 excludes bit 31 (op field
    # distinguishing B from BL), so we test bit 31 separately.
    if (opcode & UNCOND_BRANCH_IMM_MASK) == 0x14000000:
        return "BL" if (opcode & 0x80000000) else "B"

    # B.cond
    if (opcode & COND_BRANCH_IMM_MASK) == 0x54000000:
        return "B.cond"

    # CBZ / CBNZ: bits [30:25] = 011010, bit 24 = op
    if (opcode & 0x7E000000) == 0x34000000:
        return "CBNZ" if (opcode & 0x01000000) else "CBZ"

    # TBZ / TBNZ: bits [30:25] = 011011, bit 24 = op
    if (opcode & 0x7E000000) == 0x36000000:
        return "TBNZ" if (opcode & 0x01000000) else "TBZ"

    # BR / BLR / RET / ERET / DRPS
    if (opcode & BRANCH_REG_DISCRIM) == BRANCH_REG_DISCRIM:
        # bits [24:21] select the op (map1 comments say [20:16] but the
        # key values match [24:21] — 0/1/2/4/5)
        op = (opcode >> 21) & 0xF
        return BRANCH_REG_OP.get(op)

    # Exception generating: bits [31:24] = 11010100
    if (opcode & 0xFF000000) == 0xD4000000:
        opc = (opcode >> 21) & 0x7
        return EXCEPTION_GEN.get(opc)

    # System: bits [31:22] = 1101010100
    if (opcode & SYSTEM_OP_DISCRIM) == SYSTEM_OP_DISCRIM:
        return _decode_system(opcode)

    return None


def _decode_system(opcode):
    op0 = (opcode >> 19) & 0x3
    op1 = (opcode >> 16) & 0x7
    crn = (opcode >> 12) & 0xF
    crm = (opcode >> 8) & 0xF
    op2 = (opcode >> 5) & 0x7
    L = (opcode >> 21) & 1

    # Hints: op1 = 011, CRn = 0010 (NOP, YIELD, WFE, ...)
    if op1 == 0b011 and crn == 0b0010:
        return HINT_OP.get(op2)

    # Barriers: op1 = 011, CRn = 0011 (DSB, DMB, ISB)
    if op1 == 0b011 and crn == 0b0011:
        return BARRIER_OP.get(op2)

    # Everything else in SYSTEM space is MRS or MSR.
    return "MRS" if L else "MSR"


# ---------------------------------------------------------------------------
# Load / store
# ---------------------------------------------------------------------------

def _decode_load_store(opcode):
    size = (opcode >> 30) & 0x3
    V = (opcode >> 26) & 1

    # 1. Load register (literal): bits [29:27] = 011, bits [25:24] = 00
    if (opcode & 0x3B000000) == 0x18000000:
        opc = (opcode >> 30) & 0x3
        return LDR_LITERAL.get((opc, V))

    # 2. Exclusive / acquire-release (mask 0xFFFFFC00 from map1)
    key = opcode & ATOMIC_MASK
    if key in ATOMIC_OP:
        return ATOMIC_OP[key]
    if key in EXCLUSIVE_PAIR:
        return EXCLUSIVE_PAIR[key]

    # 3. Load / store pair (register): bits [29:27] = 101, bit 25 = 0
    if (opcode & 0x3A000000) == 0x28000000:
        L = (opcode >> 22) & 1
        return LOAD_STORE_PAIR.get((V, L))

    # 4. Single register (unsigned offset): bits [29:27] = 111,
    #    bits [25:24] = 01, V = 0 (GPR forms only here)
    if V == 0 and (opcode & 0x3B000000) == 0x39000000:
        return _single_register_mnemonic(opcode, "unsigned")

    # 5. Single register (unscaled / pre / post / unpriv): same top shape
    #    but bits [25:24] = 00
    if V == 0 and (opcode & 0x3B000000) == 0x38000000:
        return _single_register_mnemonic(opcode, "unscaled")

    return None


def _single_register_mnemonic(opcode, form):
    """Compose the mnemonic for a single-register load/store.

    form = "unsigned" for bits [25:24] = 01 (base STR/LDR)
           "unscaled" for bits [25:24] = 00 (STUR/LDUR/STR/LDR/STTR/LDTR,
                                          depending on bits [11:10])
    """
    size = (opcode >> 30) & 0x3
    opc = (opcode >> 22) & 0x3

    # Base form: map1's LOAD_STORE_SINGLE covers opc = 00 (store) and
    # opc = 01 (load zero-extended). Sign-extended loads (opc = 10 / 11)
    # are composed below.
    L = 1 if opc in (0b01, 0b11) else 0  # bit 22 (lower bit of opc)

    # Explicit mnemonics by (size, opc)
    # opc = 00: store
    # opc = 01: load zero-extended (full-register)
    # opc = 10: load sign-extended (to 64-bit)
    # opc = 11: load sign-extended (to 32-bit)
    base = None
    if opc == 0b00:
        base = {0: "STRB", 1: "STRH", 2: "STR", 3: "STR"}[size]
    elif opc == 0b01:
        base = {0: "LDRB", 1: "LDRH", 2: "LDR", 3: "LDR"}[size]
    elif opc in (0b10, 0b11):
        # Sign-extended loads
        if size == 0:
            base = "LDRSB"
        elif size == 1:
            base = "LDRSH"
        elif size == 2:
            base = "LDRSW"
        else:  # size == 3, opc == 10/11 is unallocated
            return None

    if base is None:
        return None

    # For "unsigned" form, base mnemonic is used as-is.
    if form == "unsigned":
        return base

    # For "unscaled" form, prefix depends on bits [11:10]:
    #   00 = unscaled  → U prefix (STURB/LDURSB/STUR/LDUR...)
    #   01 = post-index → no prefix (same mnemonic as STR/LDR)
    #   10 = unprivileged → T prefix (STTRB/LDTRSB/STTR/LDTR...)
    #   11 = pre-index → no prefix
    mode = (opcode >> 10) & 0x3
    if mode == 0b00:
        return base.replace("STR", "STUR", 1).replace("LDR", "LDUR", 1)
    if mode == 0b10:
        return base.replace("STR", "STTR", 1).replace("LDR", "LDTR", 1)
    return base


# ---------------------------------------------------------------------------
# DP-REG
# ---------------------------------------------------------------------------

def _decode_dp_reg(opcode):
    op30 = (opcode >> 30) & 1
    S = (opcode >> 29) & 1
    bit21 = (opcode >> 21) & 1
    sub = (opcode >> 24) & 0x1F

    # Add/subtract (shifted register): bits [28:24] = 01011, bit 21 = 0
    # Add/subtract (extended register): bits [28:24] = 01011, bit 21 = 1
    # Both share the same mnemonic — bit 21 only affects operand syntax.
    if sub == 0b01011:
        return ADD_SUB_REG.get((1, op30, S))

    # Logical (shifted register): bits [28:24] = 01010
    if sub == 0b01010:
        opc = (opcode >> 29) & 0x3
        N = (opcode >> 21) & 1
        base = LOGICAL_REG.get(opc)
        if base is None:
            return None
        if N:
            return {"AND": "BIC", "ORR": "ORN",
                    "EOR": "EON", "ANDS": "BICS"}.get(base)
        return base

    # Add/subtract with carry: bits [28:21] = 11010000
    if (opcode & 0x1FE00000) == 0x1A000000:
        return ADD_SUB_CARRY.get((1, op30, S))

    # Conditional select: bits [28:21] = 11010100.
    # map1 keys COND_SELECT by (op, S), but S is always 0 for CSEL-family.
    # The real discriminator is (op30, o2) where o2 is bit 10.
    if (opcode & 0x1FE00000) == 0x1A800000:
        o2 = (opcode >> 10) & 1
        return COND_SELECT.get((op30, o2))

    # Data-processing 2-source: bits [30:21] = 00 11010110
    if (opcode & 0x7FE00000) == 0x1AC00000:
        op = (opcode >> 10) & 0x3F
        return DP_TWO_SOURCE.get(op)

    # Data-processing 1-source: bits [30:21] = 10 11010110
    if (opcode & 0x7FE00000) == 0x5AC00000:
        op = (opcode >> 10) & 0x3F
        return DP_ONE_SOURCE.get(op)

    # Data-processing 3-source: bits [30:24] = 0011011
    if (opcode & 0x7F000000) == 0x1B000000:
        op31 = (opcode >> 21) & 0x7
        o0 = (opcode >> 15) & 1
        return DP_THREE_SOURCE.get((op31, o0))

    return None


# ---------------------------------------------------------------------------
# Backwards-compatible OPCODE_NAMES
# ---------------------------------------------------------------------------
# The old __init__ exported a flat dict. That model doesn't fit A64's
# hierarchical encoding (no single mask maps each word to one mnemonic),
# so OPCODE_NAMES stays empty for compatibility. Callers should use
# name_for_opcode().

OPCODE_NAMES = {}


__all__ = [
    # Entry points
    "name_for_opcode", "OPCODE_NAMES",
    "sign_extend",
    # Re-exported from map1 for downstream use
    "CONDITIONS", "classify_group",
    "PC_REL_ADDR", "PC_REL_ADDR_MASK",
    "ADD_SUB_IMM", "ADD_SUB_IMM_DISCRIM", "ADD_SUB_IMM_TAGGED",
    "LOGICAL_IMM", "MOVE_WIDE_IMM", "BITFIELD", "EXTRACT",
    "UNCOND_BRANCH_IMM", "UNCOND_BRANCH_IMM_MASK",
    "COND_BRANCH_IMM", "COND_BRANCH_IMM_MASK",
    "COMPARE_BRANCH", "TEST_BRANCH",
    "BRANCH_REG_OP", "BRANCH_REG_DISCRIM",
    "EXCEPTION_GEN", "SYSTEM_OP", "SYSTEM_OP_DISCRIM",
    "BARRIER_OP", "HINT_OP", "SYSTEM_REGISTERS",
    "LOAD_STORE_SINGLE", "LOAD_STORE_UNSIGNED_OFFSET",
    "LOAD_STORE_ADDR_MODE", "LOAD_STORE_PAIR", "PAIR_ADDR_MODE",
    "LDR_LITERAL", "ATOMIC_OP", "ATOMIC_MASK", "EXCLUSIVE_PAIR",
    "LOGICAL_REG", "ADD_SUB_REG", "ADD_SUB_CARRY",
    "COND_SELECT", "COND_COMPARE",
    "DP_TWO_SOURCE", "DP_ONE_SOURCE", "DP_THREE_SOURCE",
    "gpr", "gpr_or_sp", "simd_reg",
    "SHIFT_TYPES", "EXTEND_TYPES",
]
