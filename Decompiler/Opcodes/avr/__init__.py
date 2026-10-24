"""Custom AVR register and immediate opcode maps."""

from .map1 import (
    # Exact / system
    SYSTEM,
    # Unary
    UNARY, UNARY_MASK,
    # ALU
    REGISTER_ALU, REGISTER_ALU_MASK,
    IMMEDIATE_ALU, IMMEDIATE_ALU_MASK,
    SER_ENCODING, SER_MASK,
    # Multiply
    MULS_ENCODING, MULS_MASK,
    MULTIPLY_FRAC, MULTIPLY_FRAC_MASK,
    # MOVW
    MOVW_ENCODING, MOVW_MASK,
    # Bit ops
    BIT_T, BIT_T_MASK,
    BIT_SREG, BIT_SREG_MASK,
    # I/O
    IO_SPACE, IO_SPACE_MASK,
    IO_BIT, IO_BIT_MASK,
    # Load / store
    LOAD_STORE, LOAD_STORE_MASK,
    # 32-bit
    WIDE_MEM, WIDE_MEM_MASK,
    WIDE_BRANCH, WIDE_BRANCH_MASK,
    DES_ENCODING, DES_MASK,
    # Branch
    RELATIVE, RELATIVE_MASK,
    FLAG_BRANCH, FLAG_BRANCH_MASK,
    # Aliases
    BRANCH_FLAGS,
    BRBS_ALIASES, BRBC_ALIASES,
    BSET_ALIASES, BCLR_ALIASES,
    # Dispatch order
    DECODE_ORDER,
)


# ---------------------------------------------------------------------------
# Backward-compatible flat dict
# ---------------------------------------------------------------------------
# Callers that did OPCODE_NAMES[word & mask] for the two ALU families keep
# working. This is a *partial* view — everything else goes through
# name_for_opcode() / decode().
OPCODE_NAMES = dict(REGISTER_ALU)
OPCODE_NAMES.update(IMMEDIATE_ALU)


# ---------------------------------------------------------------------------
# Mnemonics that consume 4 bytes
# ---------------------------------------------------------------------------
WIDE_MNEMONICS = frozenset({"LDS", "STS", "JMP", "CALL", "DES"})


# ---------------------------------------------------------------------------
# Dispatch internals
# ---------------------------------------------------------------------------

def _match(word):
    """Walk DECODE_ORDER top-to-bottom; return (table_name, mnemonic) or None."""
    for name, table, mask, _is32 in DECODE_ORDER:
        key = word & mask
        if key in table:
            return name, table[key]
    return None


def _resolve_alias(table_name, mnemonic, word):
    """Convert flag-bit encodings into their named aliases."""
    if table_name == "FLAG_BRANCH":
        s = word & 0x7
        if mnemonic == "BRBS":
            return BRBS_ALIASES.get(s, mnemonic)
        if mnemonic == "BRBC":
            return BRBC_ALIASES.get(s, mnemonic)
    elif table_name == "BIT_SREG":
        s = word & 0x7
        if mnemonic == "BSET":
            return BSET_ALIASES.get(s, mnemonic)
        if mnemonic == "BCLR":
            return BCLR_ALIASES.get(s, mnemonic)
    return mnemonic


def _strip_operands(mnemonic):
    """'LD Rd, X+' -> 'LD'.  'ADD' -> 'ADD'."""
    if " " in mnemonic:
        return mnemonic.split(" ", 1)[0]
    return mnemonic


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def name_for_opcode(opcode):
    """Return the mnemonic for a 16-bit AVR instruction word, or None.

    Aliases are resolved:
        BRBS s=1    -> "BREQ"
        BRBC s=1    -> "BRNE"
        BSET s=7    -> "SEI"
        BCLR s=7    -> "CLI"
        LDI  K=0xFF -> "SER"

    For load/store mnemonics the pointer-addressing suffix is stripped:
    0x900C returns "LD" (the caller must render "Rd, X" from the word's
    [3:0] and [8:4] fields).
    """
    # SER alias is checked first — its encoding collides with LDI's mask.
    if (opcode & SER_MASK) == SER_ENCODING:
        return "SER"

    match = _match(opcode)
    if match is None:
        return None
    table_name, mnemonic = match
    mnemonic = _resolve_alias(table_name, mnemonic, opcode)
    return _strip_operands(mnemonic)


def is_32_bit(word):
    """Return True if this word begins a 4-byte AVR instruction."""
    return name_for_opcode(word) in WIDE_MNEMONICS


def instruction_size(word):
    """Return 2 or 4 — the byte length of this AVR instruction."""
    return 4 if is_32_bit(word) else 2


def decode(word):
    """Full decode: return (mnemonic, size_bytes) or None.

    This is the entry point the disassembler should use. It answers both
    "what is this?" and "how far do I advance the PC?" in one call.
    """
    m = name_for_opcode(word)
    if m is None:
        return None
    return (m, 4 if m in WIDE_MNEMONICS else 2)


__all__ = [
    # Primary API
    "name_for_opcode", "is_32_bit", "instruction_size", "decode",
    # Backward compat
    "OPCODE_NAMES", "BRANCH_FLAGS",
    # Re-exported tables (for callers that need finer control)
    "SYSTEM",
    "UNARY", "UNARY_MASK",
    "REGISTER_ALU", "REGISTER_ALU_MASK",
    "IMMEDIATE_ALU", "IMMEDIATE_ALU_MASK",
    "SER_ENCODING", "SER_MASK",
    "MULS_ENCODING", "MULS_MASK",
    "MULTIPLY_FRAC", "MULTIPLY_FRAC_MASK",
    "MOVW_ENCODING", "MOVW_MASK",
    "BIT_T", "BIT_T_MASK",
    "BIT_SREG", "BIT_SREG_MASK",
    "IO_SPACE", "IO_SPACE_MASK",
    "IO_BIT", "IO_BIT_MASK",
    "LOAD_STORE", "LOAD_STORE_MASK",
    "WIDE_MEM", "WIDE_MEM_MASK",
    "WIDE_BRANCH", "WIDE_BRANCH_MASK",
    "DES_ENCODING", "DES_MASK",
    "RELATIVE", "RELATIVE_MASK",
    "FLAG_BRANCH", "FLAG_BRANCH_MASK",
    "BRBS_ALIASES", "BRBC_ALIASES",
    "BSET_ALIASES", "BCLR_ALIASES",
    "DECODE_ORDER", "WIDE_MNEMONICS",
]
