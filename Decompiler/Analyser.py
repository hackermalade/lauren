"""Analysis passes: functions, basic blocks, CFG, xrefs, switches,
stack frames. Consumes a flat instruction list from Disassembler.
No rendering, no I/O."""

import bisect
import re


class Analyser:
    def __init__(self, instructions):
        # instructions: list of (addr, mnem, oper)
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

    # ------------------------------------------------------------------
    _BRANCH_MNEMONICS = {
        "JMP", "CALL", "CALLF", "JMPF",
        "JE", "JZ", "JNE", "JNZ", "JB", "JNB", "JBE", "JA",
        "JL", "JNL", "JLE", "JNLE", "JS", "JNS", "JO", "JNO",
        "JP", "JNP", "JC", "JNC", "JCXZ", "JECXZ", "JRCXZ",
        "LOOP", "LOOPE", "LOOPNE", "LOOPZ", "LOOPNZ",
    }

    def _build_jump_targets(self):
        for addr, mnem, oper in self.instructions:
            if not oper or mnem not in self._BRANCH_MNEMONICS:
                continue
            for m in re.finditer(r"0x[0-9a-fA-F]+", oper):
                try:
                    target = int(m.group(), 16)
                except ValueError:
                    continue
                self.jump_targets.setdefault(target, []).append(addr)

    # ------------------------------------------------------------------
    def _detect_functions(self):
        if not self.instructions:
            return
        prologues = []
        prev = None
        for a, m, o in self.instructions:
            if prev is not None:
                pa, pm, po = prev
                if pm == "PUSH" and ("rbp" in po or "ebp" in po) \
                   and m == "MOV" and ("rbp" in o or "ebp" in o) \
                   and "rsp" in o:
                    prologues.append(pa)
            prev = (a, m, o)

        if not prologues:
            self.functions["main"] = (self.instructions[0][0],
                                      self.instructions[-1][0])
            return

        prologues.sort()
        ret_addrs = [a for (a, m, _) in self.instructions if m in ("RET", "RETN")]
        ret_addrs.sort()

        for idx, start in enumerate(prologues):
            upper = prologues[idx + 1] if idx + 1 < len(prologues) else None
            i = bisect.bisect_right(ret_addrs, start)
            end = None
            if i < len(ret_addrs):
                r = ret_addrs[i]
                if upper is None or r < upper:
                    end = r
            if end is None:
                end = (upper - 1) if upper else self.instructions[-1][0]
            self.functions[f"sub_{start:08X}"] = (start, end)

    def _build_basic_blocks(self):
        self.basic_blocks = []
        if not self.instructions:
            return
        block_start = self.instructions[0][0]
        members = []
        for addr, m, oper in self.instructions:
            if addr in self.jump_targets and members:
                self.basic_blocks.append((block_start, members[-1][0]))
                block_start = addr
                members = []
            if not members:
                block_start = addr
            members.append((addr, m, oper))
            if m in ("JMP", "RET", "RETN") or (m.startswith("J") and m != "JMP"):
                self.basic_blocks.append((block_start, addr))
                block_start = None
                members = []
        if members:
            self.basic_blocks.append((block_start, members[-1][0]))

    def _build_cfg(self):
        self.cfg = {}
        if not self.basic_blocks:
            return
        by_addr = {a: (m, o) for (a, m, o) in self.instructions}
        addrs = [a for (a, _, _) in self.instructions]
        idx_of = {a: i for i, a in enumerate(addrs)}
        n = len(addrs)

        def next_addr(a):
            i = idx_of.get(a)
            if i is None or i + 1 >= n:
                return None
            return addrs[i + 1]

        for start, end in self.basic_blocks:
            if start is None or end is None:
                continue
            entry = by_addr.get(end)
            if entry is None:
                self.cfg[start] = []
                continue
            last_mnem, last_oper = entry
            succ = []
            if last_mnem in ("RET", "RETN"):
                pass
            elif last_mnem == "JMP":
                for m in re.finditer(r"0x[0-9a-fA-F]+", last_oper):
                    try: succ.append(int(m.group(), 16))
                    except: pass
            elif last_mnem.startswith("J"):
                for m in re.finditer(r"0x[0-9a-fA-F]+", last_oper):
                    try: succ.append(int(m.group(), 16))
                    except: pass
                na = next_addr(end)
                if na is not None:
                    succ.append(na)
            else:
                na = next_addr(end)
                if na is not None:
                    succ.append(na)
            self.cfg[start] = succ

    def _compute_xrefs(self):
        self.xrefs = {}
        pattern = re.compile(r"0x[0-9a-fA-F]+")
        for addr, mnem, oper in self.instructions:
            if not oper:
                continue
            for m in pattern.finditer(oper):
                try:
                    target = int(m.group(), 16)
                except ValueError:
                    continue
                self.xrefs.setdefault(target, []).append(addr)

    def _detect_switch_tables(self):
        self.switch_tables = {}
        for i in range(len(self.instructions) - 1):
            a1, m1, o1 = self.instructions[i]
            a2, m2, o2 = self.instructions[i + 1]
            if m1 == "CMP" and m2.startswith("J") and m2 != "JMP":
                self.switch_tables[a1] = {"cmp": o1, "jump": m2}

    def _analyze_stack_frames(self):
        self.stack_vars = {}
        if not self.functions:
            return
        pattern = re.compile(r"\[(r|e)bp\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]")
        ranges = []
        for name, (start, end) in self.functions.items():
            if start is None or end is None:
                continue
            ranges.append((start, end, name))
        ranges.sort()
        bounds = [r[0] for r in ranges]

        for addr, mnem, oper in self.instructions:
            if not oper:
                continue
            m = pattern.search(oper)
            if not m:
                continue
            i = bisect.bisect_right(bounds, addr) - 1
            if i < 0:
                continue
            fstart, fend, fname = ranges[i]
            if not (fstart <= addr <= fend):
                continue
            sign = m.group(2)
            off = int(m.group(3), 0)
            if sign == "-":
                off = -off
            self.stack_vars.setdefault(fname, {}).setdefault(off, []).append(addr)

    def _rename_variables(self):
        self.renamed_vars = {}
        for name, offsets in self.stack_vars.items():
            var_map = {}
            for i, off in enumerate(sorted(offsets.keys())):
                var_map[off] = f"var_{i}"
            self.renamed_vars[name] = var_map
