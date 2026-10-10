"""
Decompiler/FunctionDis.py

Symbol table, function discovery, and labeled rendering.

Symbol naming:
    Known function start   ->  sub_XXXXXXXX
    Non-function label     ->  .L_XXXXXXXX
    Default (no symbol)    ->  0xXXXXXXXX

Rewriting policy:
    An operand is rewritten to a symbol name only if the whole operand
    string is a bare hex address. That covers JMP/CALL/Jcc targets,
    which the decoder already resolves to absolute addresses.

    Immediates, stack offsets, and RIP-relative displacements are left
    alone. RIP-relative displacements are not addresses; they only
    become addresses after adding the next-instruction address, which
    the symbol table does not know.

Function discovery sources:
    1. Prologues detected by the Analyser.
    2. CALL targets.
    3. Instruction right after a RET/RETN, if it looks like a real
       prologue. Alignment padding (NOP runs, INT3 runs) does not
       qualify, so padding between functions is not labeled.
"""

import re


SYMBOL_RE = re.compile(r"0x([0-9a-fA-F]+)")


# ======================================================================
# Symbol table
# ======================================================================
class SymbolTable:
    """Address -> name. Two banks: functions and labels."""

    def __init__(self):
        self.functions = {}   # addr -> "sub_XXXXXXXX"
        self.labels = {}      # addr -> ".L_XXXXXXXX"

    def add_function(self, addr):
        if addr not in self.functions:
            self.functions[addr] = f"sub_{addr:08X}"
            # A function start is never also a plain label.
            self.labels.pop(addr, None)

    def add_label(self, addr):
        if addr in self.functions:
            return
        if addr not in self.labels:
            self.labels[addr] = f".L_{addr:08X}"

    def name_for(self, addr):
        if addr in self.functions:
            return self.functions[addr]
        if addr in self.labels:
            return self.labels[addr]
        return None

    def all_starts(self):
        s = set(self.functions)
        s.update(self.labels)
        return s

    def rewrite(self, text):
        """
        Replace an operand with a symbol name only if the entire operand
        is a bare hex address. This is the correct rule for x86 branch
        operands (already resolved to absolute addresses by the
        decoder) and does not touch immediates, stack offsets, or RIP
        displacements.
        """
        if not text:
            return text

        m = re.fullmatch(r"\s*0x([0-9a-fA-F]+)\s*", text)
        if m:
            try:
                addr = int(m.group(1), 16)
            except ValueError:
                return text
            name = self.name_for(addr)
            return name if name else text

        return text


# ======================================================================
# Function disassembler
# ======================================================================
# Instructions that clearly begin a new function when they follow a
# terminator. This is intentionally conservative: NOP and INT3 runs do
# not qualify, so padding between functions is not promoted.
_PROLOGUE_STARTERS = {"PUSH", "ENDBR64", "ENDBR32"}


class FunctionDisassembler:
    """
    Take a flat instruction list and an Analyser, discover function
    starts, build a symbol table, and render labeled output.
    """

    def __init__(self, instructions, analyser, mode="x64"):
        self.instructions = instructions
        self.analyser = analyser
        self.mode = mode
        self.symbols = SymbolTable()
        self.comments = {}      # addr -> str
        self._discover()

    # ------------------------------------------------------------------
    def _looks_like_prologue(self, mnem, oper):
        """Return True if (mnem, oper) looks like the first instruction
        of a function, not alignment padding."""
        oper_l = (oper or "").lower()

        if mnem in _PROLOGUE_STARTERS:
            return True

        if mnem == "MOV" and "rsp" in oper_l and oper_l.strip().startswith("rbp"):
            return True
        if mnem == "MOV" and oper_l.strip().startswith("rbp"):
            return True

        if mnem == "SUB" and oper_l.strip().startswith("rsp"):
            return True

        # MSVC sometimes begins with these when the function has no
        # frame pointer.
        if mnem == "MOV" and oper_l.strip().startswith("qword ptr [rsp"):
            return True

        return False

    # ------------------------------------------------------------------
    def _discover(self):
        """
        Collect function starts from:
          - prologue detection (analyser.functions)
          - CALL targets
          - real prologues right after a RET/RETN
        Then register every remaining jump target as a label.
        """
        starts = set()

        # From analyser (prologue detection already ran there)
        for _name, (s, e) in self.analyser.functions.items():
            if s is not None:
                starts.add(s)

        # From CALL targets
        for _addr, mnem, oper in self.instructions:
            if mnem in ("CALL", "CALLF"):
                for m in SYMBOL_RE.finditer(oper or ""):
                    try:
                        starts.add(int(m.group(1), 16))
                    except ValueError:
                        pass

        # Fall-through after a terminator, only if it looks like a
        # real prologue. Skips NOP and INT3 padding.
        terminators = {"RET", "RETN"}
        by_addr = {a: (m, o) for (a, m, o) in self.instructions}
        addrs = [a for (a, _, _) in self.instructions]
        for i, a in enumerate(addrs):
            if i == 0:
                continue
            prev = by_addr.get(addrs[i - 1])
            if not prev or prev[0] not in terminators:
                continue
            cur = by_addr.get(a)
            if cur is None:
                continue
            mnem, oper = cur
            if self._looks_like_prologue(mnem, oper):
                starts.add(a)

        for s in starts:
            self.symbols.add_function(s)

        # Remaining jump targets become labels, unless they are already
        # function starts.
        for target in self.analyser.jump_targets.keys():
            if target not in self.symbols.functions:
                self.symbols.add_label(target)

    # ------------------------------------------------------------------
    def add_comment(self, addr, text):
        self.comments[addr] = text

    def _function_ranges(self):
        """
        Return a sorted list of (start, end, name) for every function
        start, extending each to just before the next known start.
        """
        starts = sorted(self.symbols.functions.keys())
        if not starts:
            return []
        addrs = [a for (a, _, _) in self.instructions]
        idx_of = {a: i for i, a in enumerate(addrs)}
        ranges = []
        for i, s in enumerate(starts):
            i0 = idx_of.get(s)
            if i0 is None:
                continue
            if i + 1 < len(starts):
                i1 = idx_of.get(starts[i + 1])
                end = addrs[i1 - 1] if i1 is not None and i1 > 0 else addrs[-1]
            else:
                end = addrs[-1]
            ranges.append((s, end, self.symbols.functions[s]))
        return ranges

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------
    def render(self, with_comments=True):
        """Full listing with function headers, labels, and resolved symbols."""
        lines = []
        ranges = self._function_ranges()
        range_of = {r[0]: r for r in ranges}

        for addr, mnem, oper in self.instructions:
            if addr in range_of:
                _, _, name = range_of[addr]
                if lines:
                    lines.append("")
                lines.append(f"{name}:")

            if addr in self.symbols.labels and addr not in range_of:
                lines.append(f"{self.symbols.labels[addr]}:")

            resolved = self.symbols.rewrite(oper)
            comment = self.comments.get(addr, "") if with_comments else ""
            line = f"    0x{addr:08X}:  {mnem:<7}  {resolved}"
            if comment:
                line += f"  ; {comment}"
            lines.append(line.rstrip())

        return "\n".join(lines)

    def render_flat(self, with_comments=True):
        """Same instructions, no function headers or labels."""
        out = []
        for addr, mnem, oper in self.instructions:
            resolved = self.symbols.rewrite(oper)
            comment = self.comments.get(addr, "") if with_comments else ""
            line = f"0x{addr:08X}:  {mnem}  {resolved}"
            if comment:
                line += f"  ; {comment}"
            out.append(line)
        return "\n".join(out)

    def list_functions(self):
        ranges = self._function_ranges()
        out = []
        for s, e, name in sorted(ranges, key=lambda r: r[0]):
            out.append(f"{name}:  0x{s:08X} - 0x{e:08X}")
        return "\n".join(out)

    # ------------------------------------------------------------------
    def symbol_map(self):
        return dict(self.symbols.functions)
