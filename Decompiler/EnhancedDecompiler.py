"""Public facade. Keeps the API that lauren.py already uses."""

from . import Processor as cpu
from .Engine import Engine
from .FunctionDis import SymbolTable


class EnhancedDecompiler:
    """Thin wrapper around Engine. Presents:
        disassemble_file(path, address, ...)
        disassemble_auto(path)
        disassemble_bytes(data, address, ...)
        start_streaming(path) -> session (has .step(), .done)
        finish_streaming(instructions)
        render(with_comments=True)      <- new: labeled listing
        render_flat(with_comments=True) <- new: no labels
        list_functions()                <- new: symbol listing
        symbols                         <- new: dict addr -> name
    """

    def __init__(self, mode=cpu.MODE_X64, backend="both", log_callback=None):
        self._engine = Engine(mode=mode, backend=backend,
                              log_callback=log_callback)
        self.comments = {}   # addr -> str, exposed for the GUI

    # ------------------------------------------------------------------
    # Pass-through properties
    # ------------------------------------------------------------------
    @property
    def mode(self):           return self._engine.mode
    @mode.setter
    def mode(self, v):        self._engine.mode = v; self._engine._disassembler.mode = v

    @property
    def backend(self):        return self._engine.backend
    @property
    def backend_used(self):   return self._engine.backend_used
    @property
    def instructions(self):   return self._engine.instructions
    @property
    def capstone_instructions(self): return self._engine.capstone_instructions
    @property
    def table_instructions(self):    return self._engine.table_instructions
    @property
    def pe_sections(self):    return self._engine.pe_sections
    @property
    def image_base(self):     return self._engine.image_base

    @property
    def functions(self):
        if self._engine.analyser is None:
            return {}
        return self._engine.analyser.functions

    @property
    def basic_blocks(self):
        if self._engine.analyser is None:
            return []
        return self._engine.analyser.basic_blocks

    @property
    def cfg(self):
        return self._engine.analyser.cfg if self._engine.analyser else {}

    @property
    def xrefs(self):
        return self._engine.analyser.xrefs if self._engine.analyser else {}

    @property
    def jump_targets(self):
        return self._engine.analyser.jump_targets if self._engine.analyser else {}

    @property
    def stack_vars(self):
        return self._engine.analyser.stack_vars if self._engine.analyser else {}

    @property
    def renamed_vars(self):
        return self._engine.analyser.renamed_vars if self._engine.analyser else {}

    @property
    def symbols(self):
        if self._engine.funcd is None:
            return {}
        return self._engine.funcd.symbol_map()

    # ------------------------------------------------------------------
    # Disassembly
    # ------------------------------------------------------------------
    def disassemble_file(self, path, address=0, max_instructions=2_000_000,
                         progress_callback=None):
        return self._engine.disassemble_file(path, address)

    def disassemble_auto(self, path, max_instructions=2_000_000,
                         progress_callback=None):
        return self._engine.disassemble_auto(path)

    def disassemble_bytes(self, data, address=0, max_instructions=2_000_000,
                          progress_callback=None):
        return self._engine.disassemble_bytes(data, address)

    def start_streaming(self, path, max_instructions=2_000_000):
        return self._engine.start_streaming(path)

    def finish_streaming(self, all_instructions):
        self._engine.finish_streaming(all_instructions)
        # Propagate comments into the FunctionDisassembler
        if self._engine.funcd is not None:
            self._engine.funcd.comments = self.comments

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------
    def render(self, with_comments=True):
        """Labeled listing with sub_XXXX: headers and resolved symbols."""
        if self._engine.funcd is None:
            return ""
        self._engine.funcd.comments = self.comments
        return self._engine.funcd.render(with_comments=with_comments)

    def render_flat(self, with_comments=True):
        if self._engine.funcd is None:
            return ""
        self._engine.funcd.comments = self.comments
        return self._engine.funcd.render_flat(with_comments=with_comments)

    def list_functions(self):
        if self._engine.funcd is None:
            return ""
        return self._engine.funcd.list_functions()

    # ------------------------------------------------------------------
    # Compatibility helpers (older API)
    # ------------------------------------------------------------------
    def get_asm(self, with_comments=True):
        return self.render_flat(with_comments=with_comments)

    def get_asm_with_arrows(self, with_comments=True):
        return self.render(with_comments=with_comments)

    def add_comment(self, addr, text):
        self.comments[addr] = text

    def get_diff_report(self, limit=None):
        diffs = self._engine.diff()
        if limit is not None:
            diffs = diffs[:limit]
        lines = ["=" * 96,
                 "DISASSEMBLY DIFF  --  Capstone vs Table",
                 "=" * 96,
                 f"Capstone: {len(self.capstone_instructions)}",
                 f"Table:    {len(self.table_instructions)}",
                 f"Diffs:    {len(self._engine.diff())}",
                 "",
                 f'{"ADDR":>14}  {"CAPSTONE":<38}  {"TABLE":<38}',
                 "-" * 96]
        for addr, cm, co, tm, to in diffs:
            c = f"{cm} {co}".strip() if cm else "<none>"
            t = f"{tm} {to}".strip() if tm else "<none>"
            lines.append(f"0x{addr:012X}  {c[:38]:<38}  {t[:38]:<38}")
        lines.append("=" * 96)
        return "\n".join(lines)
