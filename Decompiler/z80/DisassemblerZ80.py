"""Z80 linear disassembler. Same API as the x86 Disassembler."""

import re
from .OpcodeTableZ80 import get_tables, _OPERAND_BYTES


_REG_R     = ["b", "c", "d", "e", "h", "l", "(hl)", "a"]
_REG_R_IX  = ["b", "c", "d", "e", "ixh", "ixl", None, "a"]
_REG_R_IY  = ["b", "c", "d", "e", "iyh", "iyl", None, "a"]
_REG_DD    = ["bc", "de", "hl", "sp"]
_REG_DD_IX = ["bc", "de", "ix", "sp"]
_REG_DD_IY = ["bc", "de", "iy", "sp"]

_TOKEN_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")


def _disp_value(b):
    """Signed decimal for a displacement byte (no leading +)."""
    return str(b if b < 128 else b - 256)


class DisassemblerZ80:
    def __init__(self, mode="z80"):
        self.mode = mode
        self.base, self.prefixed = get_tables()

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------
    def decode(self, data, base_address, max_instructions=2_000_000):
        out = []
        i = 0
        L = len(data)
        while i < L and len(out) < max_instructions:
            try:
                r = self._decode_one(data, i, base_address + i)
            except Exception:
                r = None
            if r is None:
                out.append((base_address + i, "DB", f"{data[i]:02X}"))
                i += 1
            else:
                mnem, oper, new_i = r
                out.append((base_address + i, mnem, oper))
                i = new_i
        return out

    def decode_step(self, data, base_address, byte_offset, limit):
        out = []
        i = byte_offset
        L = len(data)
        while i < L and len(out) < limit:
            try:
                r = self._decode_one(data, i, base_address + i)
            except Exception:
                r = None
            if r is None:
                out.append((base_address + i, "DB", f"{data[i]:02X}"))
                i += 1
            else:
                mnem, oper, new_i = r
                out.append((base_address + i, mnem, oper))
                i = new_i
        done = i >= L or len(out) < limit
        return out, i, done

    # ------------------------------------------------------------------
    # Single instruction
    # ------------------------------------------------------------------
    def _decode_one(self, data, offset, address):
        if offset >= len(data):
            return None
        b0 = data[offset]

        prefixes = ()
        entry = None
        opcode = None
        pre_disp = None
        cursor = offset + 1

        if b0 == 0xCB:
            if cursor >= len(data):
                return None
            prefixes = ("CB",)
            opcode = data[cursor]; cursor += 1
            entry = self.prefixed.get((prefixes, opcode))

        elif b0 == 0xED:
            if cursor >= len(data):
                return None
            prefixes = ("ED",)
            opcode = data[cursor]; cursor += 1
            entry = self.prefixed.get((prefixes, opcode))

        elif b0 in (0xDD, 0xFD):
            p0 = "DD" if b0 == 0xDD else "FD"
            if cursor >= len(data):
                return None
            b1 = data[cursor]
            if b1 == 0xCB:
                prefixes = (p0, "CB")
                if cursor + 2 >= len(data):
                    return None
                pre_disp = data[cursor + 1]
                opcode = data[cursor + 2]
                cursor += 3
                entry = self.prefixed.get((prefixes, opcode))
            else:
                prefixes = (p0,)
                opcode = b1
                cursor += 1
                entry = self.prefixed.get((prefixes, opcode))

        else:
            opcode = b0
            entry = self.base.get(opcode)

        if entry is None:
            return None

        # Read operand bytes
        operand_vals = {}
        for tok in entry.operands:
            size = _OPERAND_BYTES.get(tok, 0)
            if size == 0 or cursor + size > len(data):
                return None
            if size == 1:
                operand_vals[tok] = data[cursor]
                cursor += 1
            else:
                lo = data[cursor]; hi = data[cursor + 1]
                operand_vals[tok] = lo | (hi << 8)
                cursor += 2

        mnem, oper = self._format(
            entry, prefixes, operand_vals, pre_disp, address, cursor - offset)
        return mnem, oper, cursor

    # ------------------------------------------------------------------
    # Formatting
    # ------------------------------------------------------------------
    def _format(self, entry, prefixes, operand_vals, pre_disp, insn_addr,
                insn_size):
        values = dict(entry.values)

        # Registers from the opcode byte
        if "r" in values:
            values["r"] = self._resolve_r(values["r"], prefixes, pre_disp)
        if "r1" in values:
            values["r1"] = self._resolve_r(values["r1"], prefixes, pre_disp)
        if "r2" in values:
            values["r2"] = self._resolve_r(values["r2"], prefixes, pre_disp)
        if "dd" in values:
            values["dd"] = self._resolve_dd(values["dd"], prefixes)
        if "b" in values:
            values["b"] = str(values["b"])
        if "p" in values:
            values["p"] = f"0x{values['p'] * 8:02X}"

        # Operand bytes that come after the opcode
        for tok, raw in operand_vals.items():
            if tok == "n":
                values["n"] = f"0x{raw:02X}"
            elif tok == "nn":
                values["nn"] = f"0x{raw:04X}"
            elif tok == "d":
                values["d"] = _disp_value(raw)
            elif tok == "d-$-2":
                rel = raw if raw < 128 else raw - 256
                target = (insn_addr + insn_size + rel) & 0xFFFF
                values["d"] = f"0x{target:04X}"

        # DDCB: pre-disp is the displacement of (IX+d) / (IY+d)
        if pre_disp is not None:
            values["d"] = _disp_value(pre_disp)

        # If the template ends with ",r" and r resolved to a memory
        # reference, the trailing ",r" is redundant.
        template = entry.mnemonic
        if template.endswith(",r") and values.get("r") in (
                "(hl)", "(ix+d)", "(iy+d)", "(ix", "(iy)"):
            template = template[:-2]

        text = self._replace_tokens(template, values)
        # Collapse "+-" into "-"
        text = text.replace("+-", "-")

        parts = text.split(None, 1)
        if len(parts) == 2:
            return parts[0], parts[1]
        return parts[0], ""

    def _resolve_r(self, idx, prefixes, pre_disp):
        if prefixes and prefixes[0] == "DD":
            if idx == 6:
                if pre_disp is not None:
                    return f"(ix+{_disp_value(pre_disp)})"
                return "(ix)"
            return _REG_R_IX[idx]
        if prefixes and prefixes[0] == "FD":
            if idx == 6:
                if pre_disp is not None:
                    return f"(iy+{_disp_value(pre_disp)})"
                return "(iy)"
            return _REG_R_IY[idx]
        return _REG_R[idx]

    def _resolve_dd(self, idx, prefixes):
        if prefixes and prefixes[0] == "DD":
            return _REG_DD_IX[idx]
        if prefixes and prefixes[0] == "FD":
            return _REG_DD_IY[idx]
        return _REG_DD[idx]

    @staticmethod
    def _replace_tokens(template, values):
        def repl(m):
            tok = m.group(0)
            return values.get(tok, tok)
        return _TOKEN_RE.sub(repl, template)
