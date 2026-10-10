"""Orchestration: file loading, PE section extraction, backend choice,
streaming driver. Ties Disassembler + Analyser + FunctionDisassembler
together and exposes the results."""

import os
import struct
import time
from pathlib import Path

from . import Processor as cpu
from .Disassembler import Disassembler
from .Analyser import Analyser
from .FunctionDis import FunctionDisassembler

try:
    import capstone
    HAS_CAPSTONE = True
except ImportError:
    capstone = None
    HAS_CAPSTONE = False


VALID_BACKENDS = ("auto", "capstone", "table", "both", "merge")


class Engine:
    def __init__(self, mode=cpu.MODE_X64, backend="both", log_callback=None):
        if backend not in VALID_BACKENDS:
            raise ValueError(f"backend must be one of {VALID_BACKENDS}")
        self.mode = mode
        self.backend = backend
        self.backend_used = None
        self._external_log = log_callback
        self.log = self._dispatch_log

        # Populated by disassemble_* / finish_streaming
        self.instructions = []
        self.capstone_instructions = []
        self.table_instructions = []

        self.analyser = None
        self.funcd = None
        self.pe_sections = None
        self.image_base = None

        self._disassembler = Disassembler(self.mode)

    # ------------------------------------------------------------------
    def _dispatch_log(self, level, message):
        print(f"[engine/{level}] {message}", flush=True)
        if self._external_log is not None:
            try:
                self._external_log(level, message)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # File / section loading
    # ------------------------------------------------------------------
    def _read_file(self, path):
        p = Path(path)
        if not p.exists():
            return None
        with open(p, "rb") as f:
            return f.read()

    def _parse_pe_sections(self, data):
        if len(data) < 0x40 or data[0:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 0x18 > len(data):
            return None
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        coff = e_lfanew + 4
        num_sections = struct.unpack_from("<H", data, coff + 2)[0]
        opt_size     = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x10B:
            image_base = struct.unpack_from("<I", data, opt + 28)[0]
        elif magic == 0x20B:
            image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        else:
            return None
        sections = []
        sec_off = opt + opt_size
        for i in range(num_sections):
            base = sec_off + i * 40
            if base + 40 > len(data):
                break
            name_raw = data[base:base + 8]
            name = name_raw.split(b"\x00", 1)[0].decode("ascii", "replace")
            vsize    = struct.unpack_from("<I", data, base + 8)[0]
            vaddr    = struct.unpack_from("<I", data, base + 12)[0]
            raw_size = struct.unpack_from("<I", data, base + 16)[0]
            raw_off  = struct.unpack_from("<I", data, base + 20)[0]
            chars    = struct.unpack_from("<I", data, base + 36)[0]
            if chars & 0x20000000:
                sections.append({
                    "name": name, "vaddr": vaddr, "vsize": vsize,
                    "raw_off": raw_off, "raw_size": raw_size,
                    "image_base": image_base,
                    "va": image_base + vaddr,
                })
        return sections or None

    # ------------------------------------------------------------------
    # Backend resolution
    # ------------------------------------------------------------------
    def _resolve_backend(self):
        if self.backend == "capstone":
            if not HAS_CAPSTONE:
                raise RuntimeError("capstone not installed")
            return "capstone"
        if self.backend == "table":
            return "table"
        if self.backend in ("both", "merge"):
            if not HAS_CAPSTONE:
                raise RuntimeError(f"backend={self.backend} requires capstone")
            return self.backend
        return "capstone" if HAS_CAPSTONE else "table"

    # ------------------------------------------------------------------
    # Capstone path
    # ------------------------------------------------------------------
    def _run_capstone(self, data, base_va, mode=None):
        mode = mode or self.mode
        cs_mode = cpu.capstone_mode(mode)
        if cs_mode is None:
            return []
        md = capstone.Cs(capstone.CS_ARCH_X86, cs_mode)
        md.detail = False
        md.syntax = capstone.CS_OPT_SYNTAX_INTEL
        md.skipdata = True
        md.skipdata_setup = ("db", None, None)
        out = []
        for insn in md.disasm(bytes(data), base_va):
            out.append((insn.address, (insn.mnemonic or "").upper(),
                        insn.op_str or ""))
        return out

    # ------------------------------------------------------------------
    # Table path
    # ------------------------------------------------------------------
    def _run_table(self, data, base_va, mode=None):
        old_mode = self._disassembler.mode
        self._disassembler.mode = mode or self.mode
        try:
            return self._disassembler.decode(data, base_va)
        finally:
            self._disassembler.mode = old_mode

    # ------------------------------------------------------------------
    # Entry: one-shot disassembly
    # ------------------------------------------------------------------
    def disassemble_bytes(self, data, base_va=0):
        self._reset()
        mode = self._resolve_backend()
        self.backend_used = mode

        if mode == "capstone":
            self.capstone_instructions = self._run_capstone(data, base_va)
            self.instructions = self.capstone_instructions
        elif mode == "table":
            self.table_instructions = self._run_table(data, base_va)
            self.instructions = self.table_instructions
        elif mode == "both":
            self.capstone_instructions = self._run_capstone(data, base_va)
            self.table_instructions = self._run_table(data, base_va)
            self.instructions = self.capstone_instructions
        elif mode == "merge":
            self.capstone_instructions = self._run_capstone(data, base_va)
            self.table_instructions = self._run_table(data, base_va)
            self.instructions = self._merge_streams(
                self.capstone_instructions, self.table_instructions)

        self._post_process()
        return self.instructions

    def disassemble_file(self, path, base_va=0):
        data = self._read_file(path)
        if data is None:
            return []
        return self.disassemble_bytes(data, base_va)

    def disassemble_auto(self, path):
        data = self._read_file(path)
        if data is None:
            return []

        # Auto-detect mode from PE header
        detected = cpu.pe_machine_mode(data)
        if detected is not None:
            self.mode = detected
            self._disassembler.mode = detected

        sections = self._parse_pe_sections(data)
        if sections is None:
            return self.disassemble_bytes(data, 0)

        self._reset()
        self.pe_sections = sections
        self.image_base = sections[0]["image_base"]
        mode = self._resolve_backend()
        self.backend_used = mode

        cap_all, tab_all = [], []
        for sec in sections:
            start = sec["raw_off"]
            end = start + sec["raw_size"]
            if start >= len(data):
                continue
            chunk = data[start:min(end, len(data))]
            base = sec["va"]
            if mode in ("capstone", "both", "merge"):
                cap_all.extend(self._run_capstone(chunk, base, self.mode))
            if mode in ("table", "both", "merge"):
                tab_all.extend(self._run_table(chunk, base, self.mode))

        self.capstone_instructions = cap_all
        self.table_instructions = tab_all
        if mode == "capstone":
            self.instructions = cap_all
        elif mode == "table":
            self.instructions = tab_all
        elif mode == "both":
            self.instructions = cap_all
        else:
            self.instructions = self._merge_streams(cap_all, tab_all)

        self._post_process()
        return self.instructions

    # ------------------------------------------------------------------
    # Streaming
    # ------------------------------------------------------------------
    def start_streaming(self, path):
        data = self._read_file(path)
        if data is None:
            return None
        detected = cpu.pe_machine_mode(data)
        if detected is not None:
            self.mode = detected
            self._disassembler.mode = detected
        sections = self._parse_pe_sections(data)
        if sections is None:
            return _StreamingSession(self, data, 0)
        self.pe_sections = sections
        self.image_base = sections[0]["image_base"]
        sec = sections[0]
        start = sec["raw_off"]
        end = start + sec["raw_size"]
        chunk = data[start:min(end, len(data))]
        return _StreamingSession(self, chunk, sec["va"])

    def finish_streaming(self, all_instructions):
        self.instructions = list(all_instructions)
        self.capstone_instructions = list(all_instructions)
        self.table_instructions = []
        self._post_process()

    # ------------------------------------------------------------------
    # Post-processing pipeline
    # ------------------------------------------------------------------
    def _post_process(self):
        self.analyser = Analyser(self.instructions)
        self.funcd = FunctionDisassembler(self.instructions, self.analyser,
                                          mode=self.mode)

    def _reset(self):
        self.instructions = []
        self.capstone_instructions = []
        self.table_instructions = []
        self.analyser = None
        self.funcd = None
        self.pe_sections = None
        self.image_base = None

    def _merge_streams(self, cap, tab):
        cap_addrs = {a for (a, _, _) in cap}
        out = list(cap)
        for entry in tab:
            if entry[0] not in cap_addrs:
                out.append(entry)
        out.sort(key=lambda t: t[0])
        return out

    # ------------------------------------------------------------------
    # Diff helpers
    # ------------------------------------------------------------------
    def diff(self):
        cap = {a: (m, o) for (a, m, o) in self.capstone_instructions}
        tab = {a: (m, o) for (a, m, o) in self.table_instructions}
        out = []
        for addr in sorted(set(cap) | set(tab)):
            cm, co = cap.get(addr, (None, None))
            tm, to = tab.get(addr, (None, None))
            if cm != tm or co != to:
                out.append((addr, cm, co, tm, to))
        return out


class _StreamingSession:
    """Incremental decode driver. Engine owns the Disassembler; session
    just tracks position."""

    def __init__(self, engine, data, base_va):
        self.engine = engine
        self.data = data
        self.base_va = base_va
        self.byte_pos = 0
        self.total = 0
        self.done = False
        self.mode = engine._resolve_backend()
        self._cs = None

    def _get_cs(self):
        if self._cs is None:
            cs_mode = cpu.capstone_mode(self.engine.mode)
            md = capstone.Cs(capstone.CS_ARCH_X86, cs_mode)
            md.detail = False
            md.syntax = capstone.CS_OPT_SYNTAX_INTEL
            md.skipdata = True
            md.skipdata_setup = ("db", None, None)
            self._cs = md
        return self._cs

    def step(self, chunk_size=2000):
        if self.done or self.byte_pos >= len(self.data):
            self.done = True
            return []
        if self.mode in ("capstone", "both", "merge", "auto") and HAS_CAPSTONE:
            out = self._step_capstone(chunk_size)
        else:
            out = self._step_table(chunk_size)
        if not out:
            self.done = True
        return out

    def _step_capstone(self, limit):
        chunk = self.data[self.byte_pos:]
        base_va = self.base_va + self.byte_pos
        md = self._get_cs()
        out = []
        last = 0
        for insn in md.disasm(bytes(chunk), base_va):
            out.append((insn.address, (insn.mnemonic or "").upper(),
                        insn.op_str or ""))
            last = (insn.address - base_va) + insn.size
            if len(out) >= limit:
                break
        self.byte_pos += last
        self.total += len(out)
        if self.byte_pos >= len(self.data):
            self.done = True
        return out

    def _step_table(self, limit):
        insns, new_offset, done = self.engine._disassembler.decode_step(
            self.data, self.base_va, self.byte_pos, limit)
        self.byte_pos = new_offset
        self.total += len(insns)
        if done:
            self.done = True
        return insns
