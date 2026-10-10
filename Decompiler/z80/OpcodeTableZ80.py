"""
Z80 opcode table.

Loads Instructions.json and compiles it into lookup tables:
    base:      {opcode_byte: Opcode}              unprefixed
    prefixed:  {(prefix_tuple, opcode): Opcode}   CB, DD, ED, FD, DDCB, FDCB

Byte patterns in the JSON are Zilog expressions:
    "8E"                  fixed byte
    "r+$88"               opcode + register index (r = 0..7)
    "(b<<3)+$46"          opcode + bit index
    "(dd<<4)+$4A"         opcode + register-pair index
    "(r1<<3)+r2+$40"      opcode + two register indices
Operands read after the opcode byte:
    "d"        signed displacement (1 byte)
    "n"        immediate (1 byte)
    "nn"       immediate (2 bytes, little-endian)
    "d-$-2"    relative jump offset (1 byte, target = addr + size + d)

Precedence: documented entries win over undocumented ones.
"""

import json
import re
from pathlib import Path


_DEFAULT_JSON = Path(__file__).with_name("Instructions.json")

_OPERAND_BYTES = {
    "d": 1,
    "n": 1,
    "nn": 2,
    "d-$-2": 1,
}


def _expand_byte_pattern(expr):
    """Expand a Zilog byte-pattern into [(value, {vars}), ...]."""
    expr = expr.strip()

    if re.fullmatch(r"[0-9A-Fa-f]{2}", expr):
        return [(int(expr, 16), {})]

    m = re.fullmatch(r"r\+\$([0-9A-Fa-f]+)", expr)
    if m:
        base = int(m.group(1), 16)
        return [(base + r, {"r": r}) for r in range(8)]

    m = re.fullmatch(r"p\+\$([0-9A-Fa-f]+)", expr)
    if m:
        base = int(m.group(1), 16)
        return [(base + p, {"p": p}) for p in range(8)]

    m = re.fullmatch(r"\(r<<3\)\+\$([0-9A-Fa-f]+)", expr)
    if m:
        base = int(m.group(1), 16)
        return [(base + (r << 3), {"r": r}) for r in range(8)]

    m = re.fullmatch(r"\(b<<3\)\+\$([0-9A-Fa-f]+)", expr)
    if m:
        base = int(m.group(1), 16)
        return [(base + (b << 3), {"b": b}) for b in range(8)]

    m = re.fullmatch(r"\(dd<<4\)\+\$([0-9A-Fa-f]+)", expr)
    if m:
        base = int(m.group(1), 16)
        return [(base + (dd << 4), {"dd": dd}) for dd in range(4)]

    m = re.fullmatch(r"\(r1<<3\)\+r2\+\$([0-9A-Fa-f]+)", expr)
    if m:
        base = int(m.group(1), 16)
        return [(base + (r1 << 3) + r2, {"r1": r1, "r2": r2})
                for r1 in range(8) for r2 in range(8)]

    m = re.fullmatch(r"\(b<<3\)\+r\+\$([0-9A-Fa-f]+)", expr)
    if m:
        base = int(m.group(1), 16)
        return [(base + (b << 3) + r, {"b": b, "r": r})
                for b in range(8) for r in range(8)]

    raise ValueError(f"cannot parse Z80 byte pattern: {expr!r}")


class Opcode:
    __slots__ = ("prefixes", "opcode", "mnemonic", "operands",
                 "values", "cycles", "flags", "description",
                 "undocumented", "z180")

    def __init__(self, prefixes, opcode, mnemonic, operands, values,
                 cycles, flags, description, undocumented, z180):
        self.prefixes = prefixes
        self.opcode = opcode
        self.mnemonic = mnemonic
        self.operands = operands
        self.values = values
        self.cycles = cycles
        self.flags = flags
        self.description = description
        self.undocumented = undocumented
        self.z180 = z180


def _compile_entry(entry):
    tokens = list(entry["bytes"])
    undoc = bool(entry.get("undocumented", False))
    z180 = bool(entry.get("z180", False))

    prefixes = []
    i = 0
    while i < len(tokens) and tokens[i] in ("CB", "DD", "ED", "FD"):
        prefixes.append(tokens[i])
        i += 1
    prefixes = tuple(prefixes)

    ddcb = (len(prefixes) == 2
            and prefixes[0] in ("DD", "FD")
            and prefixes[1] == "CB")

    if ddcb:
        # Byte order: prefix, prefix, disp, opcode
        if i + 1 >= len(tokens):
            return []
        # tokens[i] is "d" -- read by the decoder as pre-disp
        opcode_token = tokens[i + 1]
        trailing = tokens[i + 2:]
        operands = [t for t in trailing if t in _OPERAND_BYTES]
    else:
        if i >= len(tokens):
            return []
        opcode_token = tokens[i]
        trailing = tokens[i + 1:]
        operands = [t for t in trailing if t in _OPERAND_BYTES]

    out = []
    for value, variables in _expand_byte_pattern(opcode_token):
        # DD/FD with r=6 would be (IX+d) but needs a disp byte that
        # this entry doesn't carry. The documented (IX+d) form covers
        # that opcode.
        if ("r" in variables and variables["r"] == 6
                and prefixes and prefixes[0] in ("DD", "FD")):
            continue

        out.append((prefixes, value, Opcode(
            prefixes=prefixes,
            opcode=value,
            mnemonic=entry["mnemonic"],
            operands=operands,
            values=variables,
            cycles=entry.get("cycles", ""),
            flags=entry.get("flags", {}),
            description=entry.get("description", ""),
            undocumented=undoc,
            z180=z180,
        )))
    return out


def build_tables(json_path=None):
    """Return (base, prefixed). Documented entries win."""
    path = Path(json_path or _DEFAULT_JSON)
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)

    base = {}
    prefixed = {}

    # Documented first so undocumented never overwrites them
    raw.sort(key=lambda e: 1 if e.get("undocumented") else 0)

    for entry in raw:
        for prefixes, value, op in _compile_entry(entry):
            if not prefixes:
                if value in base and not base[value].undocumented:
                    continue
                base[value] = op
            else:
                key = (prefixes, value)
                if key in prefixed and not prefixed[key].undocumented:
                    continue
                prefixed[key] = op

    return base, prefixed


_BASE = None
_PREFIXED = None


def get_tables():
    global _BASE, _PREFIXED
    if _BASE is None:
        _BASE, _PREFIXED = build_tables()
    return _BASE, _PREFIXED
