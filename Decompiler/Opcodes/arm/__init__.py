"""Custom ARM and Thumb opcode dispatch.

ARM A32 is hierarchically encoded:

    [31:28]  condition          (0xE = AL, 0xF = unconditional v6/v8 space)
    [27:26]  category           00 = DP/multiply/halfword
                                01 = load/store single
    [27:25]  category           100 = LDM/STM
                                101 = branch
                                110 = coprocessor data transfer
                                111 = SWI / coprocessor
    [27:24]  category           1110 = coprocessor
                                1111 = SVC/SWI

The dispatcher below walks that tree, then within each leaf extracts the
sub-opcode field and looks it up in the corresponding map1 table. Condition
suffixes are appended last (empty string for AL, condition name otherwise).

The result is the mnemonic in GNU-as form: "ADDEQ", "ADDSEQ", "LDREQB",
"LDMIAEQ", "PUSHNE", "BLEQ", "BLX", "SVC", "MRSEQ", etc. Operand rendering
is the disassembler's job — this module returns only the mnemonic.
"""

from .map1 import (
    # Conditions and helpers
    BRANCH_CONDITIONS,
    CONDITIONS,
    CONDITION_ALIASES,
    condition_suffix,
    # Data processing
    DATA_PROCESSING,
    DATA_PROCESSING_TWO_OP,
    data_processing_mnemonic,
    SHIFTER_TYPES,
    SHIFTER_SPECIAL,
    # Multiply
    MULTIPLY_SHORT,
    MULTIPLY_LONG,
    # Load / store
    LOAD_STORE_BITS,
    load_store_mnemonic,
    load_store_unprivileged,
    load_store_mnemonic_full,
    HALFWORD_TRANSFERS,
    LDM_STM_MODES,
    STACK_ALIASES,
    # System
    SYSTEM_OP,
    PSR_FIELD_MASK,
    BKPT_ENCODING,
    BKPT_MASK,
    # Branch / unconditional
    BRANCH_LINK,
    UNCONDITIONAL_EXT,
    BLX_IMMEDIATE_BITS,
    PLD_BITS,
    # Thumb
    THUMB_CONDITIONAL_BRANCHES,
)


# ---------------------------------------------------------------------------
# Backward-compatible flat dict
# ---------------------------------------------------------------------------
# Callers that did OPCODE_NAMES[opcode] for data-processing opcodes 0..15
# keep working. Everything else goes through name_for_opcode().
OPCODE_NAMES = dict(DATA_PROCESSING)


# ---------------------------------------------------------------------------
# sign_extend
# ---------------------------------------------------------------------------

def sign_extend(value, bits):
    """Reinterpret `value` as a `bits`-wide signed integer."""
    if bits <= 0:
        return 0
    mask = (1 << bits) - 1
    value &= mask
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


# ---------------------------------------------------------------------------
# ARM A32 dispatch
# ---------------------------------------------------------------------------

def name_for_opcode(word):
    """Return the mnemonic for a 32-bit ARM A32 instruction word, or None.

    Condition suffix is included (empty for AL). S flag is included where
    the encoding sets it (except for TST/TEQ/CMP/CMN/MOV/MVN, where S is
    architecturally implicit and not printed).

    Branch mnemonics include condition: "B", "BEQ", "BLNE".
    Load/store include byte suffix and unprivileged T: "LDRB", "LDRBT".
    LDM/STM include addressing mode: "LDMIA", "STMDB", "PUSH", "POP".
    """
    cond = (word >> 28) & 0xF

    # Unconditional space (cond = 1111): ARMv6+ / ARMv8 extensions
    if cond == 0xF:
        return _decode_unconditional(word)

    cond_suffix = condition_suffix(cond)

    bits_27_26 = (word >> 26) & 0x3
    if bits_27_26 == 0b00:
        mnemonic = _decode_dp_word(word)
        return (mnemonic + cond_suffix) if mnemonic else None

    if bits_27_26 == 0b01:
        mnemonic = _decode_load_store_word(word)
        return (mnemonic + cond_suffix) if mnemonic else None

    bits_27_25 = (word >> 25) & 0x7
    if bits_27_25 == 0b100:
        mnemonic = _decode_ldm_stm_word(word)
        return (mnemonic + cond_suffix) if mnemonic else None

    if bits_27_25 == 0b101:
        link = (word >> 24) & 1
        return BRANCH_LINK[link] + cond_suffix

    bits_27_24 = (word >> 24) & 0xF
    if bits_27_24 == 0b1110:
        mnemonic = _decode_coproc_word(word)
        return (mnemonic + cond_suffix) if mnemonic else None

    if bits_27_24 == 0b1111:
        return "SVC" + cond_suffix

    return None


# ---------------------------------------------------------------------------
# ARM A32 — Data processing / multiply / halfword
# ---------------------------------------------------------------------------

def _decode_dp_word(word):
    """Classify word with bits [27:26] = 00."""
    # Multiply and halfword both use bits [7:4] = 1001 or bit 7=1 bit 4=1.
    bits_7_4 = (word >> 4) & 0xF
    bits_27_22 = (word >> 22) & 0x3F

    # --- Multiply: bits [7:4] = 1001 ---
    if bits_7_4 == 0b1001:
        if bits_27_22 == 0b000000 or bits_27_22 == 0b000001:
            # Short multiply: bits [27:22] in {000000, 000001}
            A = (word >> 21) & 1
            S = (word >> 20) & 1
            base = MULTIPLY_SHORT[A]
            return base + ("S" if S else "")
        if (word >> 23) & 0x1F == 0b00001:
            # Long multiply: bits [27:23] = 00001
            U = (word >> 22) & 1
            A = (word >> 21) & 1
            S = (word >> 20) & 1
            base = MULTIPLY_LONG[(U, A)]
            return base + ("S" if S else "")
        return None

    # --- Halfword: bit 7 = 1, bit 4 = 1, bits [6:5] = SH ---
    if bits_7_4 & 0x9 == 0x9:
        L = (word >> 20) & 1
        S = (word >> 6) & 1
        H = (word >> 5) & 1
        # SH = 00 is the multiply/swap space — handled above, but bit 6/5 = 00
        # with bit 7/4 = 1 doesn't happen (would be 0x9, which is 1001 = multiply)
        base = HALFWORD_TRANSFERS.get((L, (S << 1) | H))
        return base

    # --- MRS / MSR (bits [27:23] in {00010, 00110}) ---
    bits_27_23 = (word >> 23) & 0x1F
    if bits_27_23 == 0b00010:
        # MRS or MSR (register)
        op = (word >> 21) & 0x3  # bits [22:21]
        if op == 0b00 or op == 0b01:
            # MRS Rd, PSR (bit 22 = R)
            return "MRS"
        if op == 0b10:
            # MSR PSR, Rm
            return "MSR"
        return None
    if bits_27_23 == 0b00110:
        # MSR PSR, #imm (ARMv7+)
        return "MSR"

    # --- Regular data processing ---
    opcode = (word >> 21) & 0xF
    S = (word >> 20) & 1
    return data_processing_mnemonic(opcode, bool(S))


# ---------------------------------------------------------------------------
# ARM A32 — Load / store (single word/byte)
# ---------------------------------------------------------------------------

def _decode_load_store_word(word):
    """Classify word with bits [27:26] = 01."""
    P = (word >> 24) & 1
    U = (word >> 23) & 1
    B = (word >> 22) & 1
    W = (word >> 21) & 1
    L = (word >> 20) & 1
    base, _mode = load_store_mnemonic_full(P, U, B, L, W)
    return base


# ---------------------------------------------------------------------------
# ARM A32 — LDM / STM
# ---------------------------------------------------------------------------

def _decode_ldm_stm_word(word):
    """Classify word with bits [27:25] = 100."""
    P = (word >> 24) & 1
    U = (word >> 23) & 1
    W = (word >> 21) & 1
    L = (word >> 20) & 1
    rn = (word >> 16) & 0xF

    mode = LDM_STM_MODES[(P, U)]
    base = "LDM" if L else "STM"

    # Stack alias: PUSH = STMDB SP!, POP = LDMIA SP!
    if STACK_ALIASES.get((base, mode, bool(W), "sp" if rn == 0xD else "")):
        return "PUSH" if base == "STM" else "POP"

    return base + mode


# ---------------------------------------------------------------------------
# ARM A32 — Coprocessor
# ---------------------------------------------------------------------------

def _decode_coproc_word(word):
    """Classify word with bits [27:24] = 1110."""
    # Sub-group by bits [27:25]:
    bits_27_25 = (word >> 25) & 0x7
    if bits_27_25 == 0b110:
        # Coprocessor data transfer (LDC/STC) or MCRR/MRRC
        L = (word >> 20) & 1
        # For our purposes just return the family
        return "LDC" if L else "STC"
    # bits [27:24] = 1110 covers CDP/MCR/MRC
    # Refine by bit 4:
    if (word >> 4) & 1:
        # MCR or MRC (bit 20 = L: 0 = MCR, 1 = MRC)
        return "MRC" if ((word >> 20) & 1) else "MCR"
    return "CDP"


# ---------------------------------------------------------------------------
# ARM A32 — Unconditional space (cond = 1111)
# ---------------------------------------------------------------------------

def _decode_unconditional(word):
    """Decode cond=1111 (ARMv6+ / ARMv8 unconditional space)."""
    # BLX (immediate): bits [27:25] = 101
    if (word >> 25) & 0x7 == 0b101:
        return "BLX"

    bits_27_24 = (word >> 24) & 0xF
    # PLD / PLI: bits [27:24] = 0100 (PLI) or 0101 (PLD)
    if bits_27_24 == 0b0100:
        return "PLI"
    if bits_27_24 == 0b0101:
        return "PLD"

    # Hints and barriers: bits [27:24] = 0111 with bits [19:16] = 1111
    if bits_27_24 == 0b0111 and ((word >> 16) & 0xF) == 0xF:
        hint_op = (word >> 4) & 0xF
        hints = {
            0x0: "NOP",
            0x1: "YIELD",
            0x2: "WFE",
            0x3: "WFI",
            0x4: "SEV",
        }
        if hint_op in hints:
            return hints[hint_op]
        # Barriers
        barrier_op = (word >> 4) & 0xF
        if barrier_op == 0x4:
            return "DSB"
        if barrier_op == 0x5:
            return "DMB"
        if barrier_op == 0x6:
            return "ISB"
        return "HINT"

    # CPS / SETEND: bits [27:24] = 0001
    if bits_27_24 == 0b0001:
        if (word >> 20) & 0x3 == 0b00:
            return "CPS"
        if (word >> 24) & 0xF == 0b0001:
            # SETEND: specific encoding
            return "SETEND"

    # SVC (in v8 the old SWI moved here too — but usually cond=1111, 1111)
    if bits_27_24 == 0b1111:
        return "SVC"

    return "UNKNOWN"


# ---------------------------------------------------------------------------
# Thumb-1 (16-bit) dispatch — basic
# ---------------------------------------------------------------------------

def name_for_thumb_opcode(halfword):
    """Return the mnemonic for a 16-bit Thumb-1 instruction, or None.

    Thumb-2 32-bit instructions (top 5 bits = 11101/11110/11111) are NOT
    decoded here — the caller must handle the two-halfword fetch itself.
    """
    top5 = (halfword >> 11) & 0x1F

    # 000xx: shift by immediate (LSL/LSR/ASR)
    if (halfword & 0xE000) == 0x0000 and (halfword & 0x1800) != 0x1800:
        op = (halfword >> 11) & 0x3
        return {0b00: "LSL", 0b01: "LSR", 0b10: "ASR"}.get(op)

    # 00011: ADD/SUB register
    if (halfword & 0xFE00) == 0x1800:
        return "SUB" if (halfword >> 9) & 1 else "ADD"

    # 001xx: MOV/CMP/ADD/SUB immediate
    if (halfword & 0xE000) == 0x2000:
        op = (halfword >> 11) & 0x3
        return {0b00: "MOV", 0b01: "CMP", 0b10: "ADD", 0b11: "SUB"}.get(op)

    # 010000: ALU ops
    if (halfword & 0xFC00) == 0x4000:
        alu = (halfword >> 6) & 0xF
        alu_ops = {
            0x0: "AND", 0x1: "EOR", 0x2: "LSL", 0x3: "LSR",
            0x4: "ASR", 0x5: "ADC", 0x6: "SBC", 0x7: "ROR",
            0x8: "TST", 0x9: "RSB", 0xA: "CMP", 0xB: "CMN",
            0xC: "ORR", 0xD: "MUL", 0xE: "BIC", 0xF: "MVN",
        }
        return alu_ops.get(alu)

    # 010001: high-register ops, BX, BLX
    if (halfword & 0xFC00) == 0x4400:
        op = (halfword >> 8) & 0x3
        if op == 0x3:
            # BX or BLX
            return "BLX" if (halfword >> 7) & 1 else "BX"
        return {0x0: "ADD", 0x1: "CMP", 0x2: "MOV"}.get(op)

    # 01001: LDR literal
    if (halfword & 0xF800) == 0x4800:
        return "LDR"

    # 0101xx: load/store register offset (and LDRH/STRH/LDRSB/LDRSH)
    if (halfword & 0xF000) == 0x5000:
        op = (halfword >> 9) & 0x7
        ops = {
            0b000: "STR", 0b001: "STRH", 0b010: "STRB",
            0b011: "LDRSB", 0b100: "LDR", 0b101: "LDRH",
            0b110: "LDRB", 0b111: "LDRSH",
        }
        return ops.get(op)

    # 011xx: load/store immediate offset
    if (halfword & 0xE000) == 0x6000:
        op = (halfword >> 11) & 0x3
        return {0b00: "STR", 0b01: "LDR", 0b10: "STRB", 0b11: "LDRB"}.get(op)

    # 1000: LDRH/STRH immediate offset
    if (halfword & 0xF000) == 0x8000:
        return "LDRH" if (halfword >> 11) & 1 else "STRH"

    # 1001: SP-relative LDR/STR
    if (halfword & 0xF000) == 0x9000:
        return "LDR" if (halfword >> 11) & 1 else "STR"

    # 1010: ADR
    if (halfword & 0xF000) == 0xA000:
        return "ADR"

    # 1011: ADD/SUB SP, misc (extend, PUSH, POP, CPS, BKPT, hints, IT)
    if (halfword & 0xF000) == 0xB000:
        sub = (halfword >> 8) & 0xF
        if sub == 0x0:
            return "ADD"      # ADD SP, #imm
        if sub == 0x1:
            return "SUB"
        if sub in (0x2, 0x3, 0x4, 0x5):
            return "CBZ" if sub == 0x3 else (
                "CBNZ" if sub == 0x5 else "EXTEND")
        if (halfword & 0xFE00) == 0xB400:
            return "PUSH"
        if (halfword & 0xFE00) == 0xBC00:
            return "POP"
        if (halfword & 0xFF00) == 0xBE00:
            return "BKPT"
        if (halfword & 0xFF00) == 0xBF00:
            return "NOP / hint"
        return "MISC"

    # 1100: LDM/STM
    if (halfword & 0xF000) == 0xC000:
        return "LDMIA" if (halfword >> 11) & 1 else "STMIA"

    # 1101: conditional branch (bits [11:8] = cond)
    if (halfword & 0xF000) == 0xD000:
        cond = (halfword >> 8) & 0xF
        if cond < 0xE:
            return THUMB_CONDITIONAL_BRANCHES.get(cond)
        if cond == 0xE:
            return "UDF"
        return None  # 0xF is 32-bit Thumb-2 space

    # 11100: B (unconditional)
    if (halfword & 0xF800) == 0xE000:
        return "B"

    return None


# ---------------------------------------------------------------------------
# Thumb-2 detection helper
# ---------------------------------------------------------------------------

def is_thumb_32bit(first_halfword):
    """Return True if this halfword begins a 32-bit Thumb-2 instruction."""
    top5 = (first_halfword >> 11) & 0x1F
    return top5 in (0b11101, 0b11110, 0b11111)


__all__ = [
    # Public API
    "name_for_opcode",
    "name_for_thumb_opcode",
    "is_thumb_32bit",
    "sign_extend",
    "OPCODE_NAMES",
    # Re-exported from map1 for downstream use
    "BRANCH_CONDITIONS", "CONDITIONS", "CONDITION_ALIASES",
    "DATA_PROCESSING", "DATA_PROCESSING_TWO_OP",
    "SHIFTER_TYPES", "SHIFTER_SPECIAL",
    "MULTIPLY_SHORT", "MULTIPLY_LONG",
    "LOAD_STORE_BITS", "HALFWORD_TRANSFERS",
    "LDM_STM_MODES", "STACK_ALIASES",
    "SYSTEM_OP", "PSR_FIELD_MASK",
    "BKPT_ENCODING", "BKPT_MASK",
    "BRANCH_LINK", "UNCONDITIONAL_EXT",
    "THUMB_CONDITIONAL_BRANCHES",
]
