"""Z80 function detection. Reuses the parent Analyser's CFG, xrefs,
switch detection, and stack analysis."""

import bisect
from ..Analyser import Analyser


class AnalyserZ80(Analyser):
    """Overrides just _detect_functions with Z80 heuristics:
        - every CALL target is a function
        - 'push ix' / 'push iy' followed by 'ld ix/iy, ...' is a prologue
    Terminators are RET, RETI, RETN.
    """

    def __init__(self, instructions):
        # Bypass parent __init__ so we can inject our prologue logic.
        self.instructions = instructions
        self.functions = {}
        self.basic_blocks = []
        self.cfg = {}
        self.xrefs = {}
        self.jump_targets = {}
        self.switch_tables = {}
        self.stack_vars = {}
        self.renamed_vars = {}

        if instructions:
            self._build_jump_targets()
            self._detect_functions()
            self._build_basic_blocks()
            self._build_cfg()
            self._compute_xrefs()
            self._detect_switch_tables()
            self._analyze_stack_frames()
            self._rename_variables()

    def _detect_functions(self):
        if not self.instructions:
            return

        starts = set()

        # Every CALL target is a function.
        for addr, mnem, oper in self.instructions:
            if mnem.startswith("CALL"):
                for m in __import__("re").finditer(r"0x[0-9a-fA-F]+", oper or ""):
                    try:
                        starts.add(int(m.group(), 16))
                    except ValueError:
                        pass

        # Prologue: push ix/iy followed by ld ix/iy, ...
        for i in range(len(self.instructions) - 1):
            a1, m1, o1 = self.instructions[i]
            a2, m2, o2 = self.instructions[i + 1]
            o1l = (o1 or "").lower()
            o2l = (o2 or "").lower()
            if m1 == "PUSH" and m2 == "LD":
                if "ix" in o1l and o2l.startswith("ix"):
                    starts.add(a1)
                elif "iy" in o1l and o2l.startswith("iy"):
                    starts.add(a1)

        if not starts:
            self.functions["main"] = (self.instructions[0][0],
                                      self.instructions[-1][0])
            return

        starts = sorted(starts)
        ret_addrs = [a for (a, m, _) in self.instructions
                     if m in ("RET", "RETI", "RETN")]
        ret_addrs.sort()

        for idx, start in enumerate(starts):
            upper = starts[idx + 1] if idx + 1 < len(starts) else None
            i = bisect.bisect_right(ret_addrs, start)
            end = None
            if i < len(ret_addrs):
                r = ret_addrs[i]
                if upper is None or r < upper:
                    end = r
            if end is None:
                end = (upper - 1) if upper else self.instructions[-1][0]
            self.functions[f"sub_{start:04X}"] = (start, end)
