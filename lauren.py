# LAUREN 2025

import os
import sys
import ctypes
import subprocess
import shutil
import traceback
import threading
import time
import re
import string
import tempfile
from pathlib import Path
from datetime import datetime

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, simpledialog, filedialog
from tkinterdnd2 import DND_FILES, TkinterDnD

from Decompiler import EnhancedDecompiler
from miscellaneous.FileSearchEngine import FileSearchEngine
from miscellaneous.IpHopper import IPHopper, IPHopperError
from Intelligence.Osint import OSINT, Graph, format_graph_report
from Intelligence.UsernameCheck import UsernameChecker
from miscellaneous.Terminal import Terminal

try:
    from pygments import lex
    from pygments.lexers import get_lexer_for_filename, PythonLexer, CLexer, JavaLexer, TextLexer
    from pygments.token import Token
    from pygments.styles import get_style_by_name
    HAS_PYGMENTS = True
except ImportError:
    HAS_PYGMENTS = False
    print("Pygments not installed - code coloration disabled")

# Prefer C:\Temp
try:
    _preferred_tmp = r"C:\Temp"
    os.makedirs(_preferred_tmp, exist_ok=True)
    tempfile.tempdir = _preferred_tmp
    os.environ.setdefault('TMP', _preferred_tmp)
    os.environ.setdefault('TEMP', _preferred_tmp)
except Exception:
    pass


# Global prompt text for the integrated terminal
TERM_PROMPT = "lauren-$"


# ==========================================================================
# CodeColoration
# ==========================================================================
class CodeColoration:
    ASM_MNEMONICS = {
        'mov', 'push', 'pop', 'lea', 'add', 'sub', 'jmp', 'call', 'ret',
        'je', 'jz', 'jne', 'jnz', 'cmp', 'test', 'nop', 'int', 'syscall',
        'db', 'xor', 'and', 'or', 'not', 'inc', 'dec', 'shl', 'shr',
    }
    REGISTERS = {
        'rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp',
        'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp',
        'ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp',
        'al', 'ah', 'bl', 'bh', 'cl', 'ch', 'dl', 'dh',
        'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15',
        'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d',
        'rip', 'eip', 'ip',
    }

    def __init__(self, text_widget):
        self.text = text_widget
        self.setup_tags()

    def setup_tags(self):
        self.text.tag_configure('mnemonic', foreground='#ff79c6')
        self.text.tag_configure('register', foreground='#8be9fd')
        self.text.tag_configure('address', foreground='#50fa7b')
        self.text.tag_configure('comment', foreground='#6272a4')
        self.text.tag_configure('label', foreground='#ffb86c')
        self.text.tag_configure('number', foreground='#bd93f9')
        self.text.tag_configure('hex', foreground='#bd93f9')

    def highlight_assembly(self, text):
        for tag in self.text.tag_names():
            if tag not in ('sel', 'end'):
                try:
                    self.text.tag_delete(tag)
                except Exception:
                    pass
        self.setup_tags()
        lines = text.splitlines()
        for line_num, line in enumerate(lines, 1):
            if not line.strip():
                continue
            if line.startswith((';', '//', '#')):
                self.text.tag_add('comment', f"{line_num}.0", f"{line_num}.end")
                continue
            if line.rstrip().endswith(':') and ' ' not in line.strip():
                self.text.tag_add('label', f"{line_num}.0", f"{line_num}.end")
                continue
            m = re.match(r"^(\s*)(0x[0-9a-fA-F]+):\s+(\S+)\s*(.*)$", line)
            if not m:
                continue
            indent, addr, mnem, rest = m.groups()
            base = len(indent)
            self.text.tag_add('address',
                              f"{line_num}.{base}",
                              f"{line_num}.{base + len(addr)}")
            mnem_start = base + len(addr) + 1
            k = mnem_start
            while k < len(line) and line[k] == ' ':
                k += 1
            self.text.tag_add('mnemonic',
                              f"{line_num}.{k}",
                              f"{line_num}.{k + len(mnem)}")
            op_start = line.find(rest) if rest else -1
            if op_start >= 0:
                semi = line.find(';', op_start)
                op_end = semi if semi >= 0 else len(line)
                ops = line[op_start:op_end]
                for reg in self.REGISTERS:
                    for mm in re.finditer(r'\b' + re.escape(reg) + r'\b', ops):
                        self.text.tag_add(
                            'register',
                            f"{line_num}.{op_start + mm.start()}",
                            f"{line_num}.{op_start + mm.end()}")
                for mm in re.finditer(r'0x[0-9a-fA-F]+', ops):
                    self.text.tag_add(
                        'hex',
                        f"{line_num}.{op_start + mm.start()}",
                        f"{line_num}.{op_start + mm.end()}")
                if semi >= 0:
                    self.text.tag_add('comment',
                                      f"{line_num}.{semi}",
                                      f"{line_num}.end")

    def highlight(self, text, lexer_name=None):
        self.highlight_assembly(text)


# ==========================================================================
# Lauren2025
# ==========================================================================
class Lauren2025(TkinterDnD.Tk):

    def __init__(self):
        super().__init__()
        self.title("LAUREN 2025")
        self.geometry("1850x1000")
        self.configure(bg="#000")
        self.attributes("-topmost", True)

        self.current_path = Path("C:\\")
        self.current_file = None
        self.selected_items = []
        self.clipboard = []
        self.cut_mode = False
        self.file_modified = False
        self.extract_dir = None
        self.disk_paths = []

        # Subsystems
        self.decompiler = None
        self.search_engine = None
        self._terminal = None
        self._term_history = []
        self._term_history_idx = 0
        self.coloration = None
        self.hopper = None
        self.osint = None
        self.username_checker = None
        self.osint_last_graph = None

        # Streaming state
        self._stream_token = None
        self._stream_session = None
        self._stream_all = None
        self._stream_rendered = 0
        self._stream_last_ms_per_insn = 0.0

        self.create_ui()
        self.load_disks()
        self.load_pc_linux()
        self._init_terminal()

        self.bind_all("<Control-s>", lambda e: self.save_current_file())
        self.bind_all("<Control-f>", lambda e: self.show_search_dialog())
        self.bind_all("<F5>", lambda e: self.refresh_current())
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------
    # Generic log routing (thread-safe)
    # ------------------------------------------------------------------
    def _log(self, prefix, level, message):
        self.after(0, lambda: self._log_ui(prefix, level, message))

    def _log_ui(self, prefix, level, message):
        print(f"[{prefix}/{level}] {message}", flush=True)
        try:
            self.terminal_text.config(state="normal")
            self.terminal_text.insert(
                "end", f"[{prefix}/{level}] {message}\n")
            self.terminal_text.config(state="disabled")
            self.terminal_text.see("end")
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Integrated terminal
    # ------------------------------------------------------------------
    def _init_terminal(self):
        if self._terminal is None:
            self._terminal = Terminal(
                cwd=str(self.current_path),
                log_callback=self._terminal_log,
                output_callback=self._terminal_output,
            )
            self._register_terminal_commands()
            # Greet with a fresh prompt line
            self._terminal_output(f"{TERM_PROMPT} ")

    def _terminal_log(self, level, message):
        self.after(0, lambda: self._terminal_output(
            f"[{level}] {message}\n"))

    def _terminal_output(self, text):
        def _write():
            try:
                self.terminal_text.config(state="normal")
                if text == "\x0c":
                    self.terminal_text.delete(1.0, "end")
                    self.terminal_text.insert("end", f"{TERM_PROMPT} ")
                else:
                    self.terminal_text.insert("end", text)
                self.terminal_text.config(state="disabled")
                self.terminal_text.see("end")
            except Exception:
                pass
        self.after(0, _write)

    def _term_submit(self, event=None):
        cmd = self.term_input_var.get().strip()
        if not cmd:
            return "break"

        self._init_terminal()
        self._terminal_output(f"{TERM_PROMPT} {cmd}\n")

        if cmd and (not self._term_history
                    or self._term_history[-1] != cmd):
            self._term_history.append(cmd)
        self._term_history_idx = len(self._term_history)

        self.term_input_var.set("")
        self._terminal.execute(cmd)
        return "break"

    def _term_history_prev(self, event=None):
        if not self._term_history:
            return "break"
        if self._term_history_idx > 0:
            self._term_history_idx -= 1
        self.term_input_var.set(self._term_history[self._term_history_idx])
        self.term_input.icursor("end")
        return "break"

    def _term_history_next(self, event=None):
        if not self._term_history:
            return "break"
        if self._term_history_idx < len(self._term_history) - 1:
            self._term_history_idx += 1
            self.term_input_var.set(self._term_history[self._term_history_idx])
        else:
            self._term_history_idx = len(self._term_history)
            self.term_input_var.set("")
        self.term_input.icursor("end")
        return "break"

    def _term_interrupt(self, event=None):
        self._init_terminal()
        if self._terminal.is_running():
            self._terminal.cancel()
            self._terminal_output("[terminal] ^C\n")
        else:
            try:
                self.term_input.event_generate("<<Copy>>")
            except Exception:
                pass
        return "break"

    def _register_terminal_commands(self):
        T = self._terminal

        # ----- decomp -------------------------------------------------
        def cmd_decomp(args, ctx):
            if not args or args[0] in ("-h", "--help"):
                ctx.out("usage: decomp <file> [--mode x64|x86|z80] "
                        "[--backend capstone|table|both]\n")
                return 0

            path = ctx.resolve_path(args[0])
            if not path.exists() or path.is_dir():
                ctx.out(f"[decomp] not a file: {path}\n")
                return 1

            mode = "x64"
            backend = "both"
            i = 1
            while i < len(args):
                if args[i] == "--mode" and i + 1 < len(args):
                    mode = args[i + 1]
                    i += 2
                elif args[i] == "--backend" and i + 1 < len(args):
                    backend = args[i + 1]
                    i += 2
                else:
                    i += 1

            ctx.out(f"[decomp] {path.name} mode={mode} backend={backend}\n")
            try:
                d = EnhancedDecompiler(mode=mode, backend=backend)
                d.disassemble_auto(str(path))
            except Exception as e:
                ctx.out(f"[decomp] failed: {e}\n")
                return 1

            n = len(d.instructions)
            ctx.out(f"[decomp] {n} instructions\n")

            MAX = 5000
            for addr, mnem, oper in d.instructions[:MAX]:
                ctx.out(f"0x{addr:08X}:  {mnem}  {oper}\n")
            if n > MAX:
                ctx.out(f"... ({n - MAX} more instructions)\n")

            self.decompiler = d
            self._stream_all = d.instructions
            return 0

        T.register_command(
            "decomp", cmd_decomp,
            "decomp <file> [--mode x64|x86|z80] [--backend capstone|table|both]")

        # ----- ls -----------------------------------------------------
        def cmd_ls(args, ctx):
            target = ctx.resolve_path(args[0]) if args else ctx.cwd
            if not target.exists():
                ctx.out(f"[ls] not found: {target}\n")
                return 1
            if target.is_file():
                st = target.stat()
                ctx.out(f"- {st.st_size:>12}  {target.name}\n")
                return 0
            try:
                entries = sorted(target.iterdir(),
                                 key=lambda p: (not p.is_dir(),
                                                p.name.lower()))
            except PermissionError:
                ctx.out(f"[ls] permission denied: {target}\n")
                return 1
            for p in entries:
                try:
                    st = p.stat()
                    kind = "d" if p.is_dir() else "-"
                    ctx.out(f"{kind} {st.st_size:>12}  {p.name}\n")
                except OSError:
                    ctx.out(f"? {'':>12}  {p.name}\n")
            return 0

        T.register_command("ls", cmd_ls, "ls [path]                      list a directory")

        # ----- rm -----------------------------------------------------
        def cmd_rm(args, ctx):
            if not args:
                ctx.out("usage: rm [-r] <path> [path ...]\n")
                return 0
            recursive = False
            targets = []
            for a in args:
                if a in ("-r", "-rf", "-R"):
                    recursive = True
                else:
                    targets.append(a)
            if not targets:
                ctx.out("usage: rm [-r] <path> [path ...]\n")
                return 0

            rc = 0
            for p in targets:
                target = ctx.resolve_path(p)
                try:
                    if target.is_dir():
                        if not recursive:
                            ctx.out(f"[rm] {target} is a directory "
                                    f"(use -r)\n")
                            rc = 1
                            continue
                        import shutil as _sh
                        _sh.rmtree(target)
                    else:
                        target.unlink()
                    ctx.out(f"[rm] removed {target}\n")
                except Exception as e:
                    ctx.out(f"[rm] failed {target}: {e}\n")
                    rc = 1

            try:
                self.load_path(self.current_path)
            except Exception:
                pass
            return rc

        T.register_command(
            "rm", cmd_rm,
            "rm [-r] <path>                 remove a file or directory")

        # ----- python -------------------------------------------------
        def cmd_python(args, ctx):
            if not args:
                ctx.out("[python] usage:\n")
                ctx.out("  python <file.py>       run a script\n")
                ctx.out("  python -c \"<code>\"     run inline code\n")
                return 0

            if args[0] == "-c":
                code = args[1] if len(args) > 1 else ""
                try:
                    ns = {"__name__": "__main__"}
                    exec(compile(code, "<string>", "exec"), ns)
                    return 0
                except Exception:
                    ctx.out(traceback.format_exc())
                    return 1

            path = ctx.resolve_path(args[0])
            if not path.exists():
                ctx.out(f"[python] not found: {path}\n")
                return 1

            try:
                with open(path, "r", encoding="utf-8") as f:
                    src = f.read()
            except Exception as e:
                ctx.out(f"[python] cannot read: {e}\n")
                return 1

            old_argv = list(sys.argv)
            old_cwd = os.getcwd()
            try:
                sys.argv = [str(path)] + args[1:]
                os.chdir(str(ctx.cwd))
                ns = {"__name__": "__main__", "__file__": str(path)}
                exec(compile(src, str(path), "exec"), ns)
                return 0
            except SystemExit as e:
                return int(e.code) if isinstance(e.code, int) else 0
            except Exception:
                ctx.out(traceback.format_exc())
                return 1
            finally:
                sys.argv = old_argv
                try:
                    os.chdir(old_cwd)
                except Exception:
                    pass

        T.register_command("python", cmd_python,
                           "python <file.py> | python -c \"<code>\"")

        # ----- osint --------------------------------------------------
        def cmd_osint(args, ctx):
            if not args or args[0] in ("-h", "--help"):
                ctx.out("usage: osint <-u|-e|-d|-i|-p|-img> <target>\n")
                ctx.out("  -d   <domain>    domain recon\n")
                ctx.out("  -i   <ip>        ip recon\n")
                ctx.out("  -u   <username>  username enumeration\n")
                ctx.out("  -e   <email>     email mx + format inference\n")
                ctx.out("  -p   <phone>     phone metadata\n")
                ctx.out("  -img <path>      image exif\n")
                return 0

            flag = args[0]
            if len(args) < 2:
                ctx.out(f"[osint] {flag} requires a target\n")
                return 1
            target = args[1]

            def worker():
                try:
                    if flag == "-d":
                        o = self._get_osint()
                        g = Graph()
                        o.pivot_domain(target, g)
                        o.pivot_expand(g, max_rounds=1)
                        ctx.out(f"[osint] domain recon: {len(g)} nodes\n")
                        self.after(0, lambda: self._osint_done(target, g))
                    elif flag == "-i":
                        o = self._get_osint()
                        g = Graph()
                        o.pivot_ip(target, g)
                        ctx.out(f"[osint] ip recon: {len(g)} nodes\n")
                        self.after(0, lambda: self._osint_done(target, g))
                    elif flag == "-u":
                        if self.username_checker is None:
                            self.username_checker = UsernameChecker(
                                log_callback=self._username_log,
                                proxy=self._hopper_proxy())
                        hits = self.username_checker.check(target)
                        for h in hits:
                            ctx.out(f"  {h['site']:<20}  {h['url']}\n")
                        ctx.out(f"[osint] {len(hits)} hits for '{target}'\n")
                    elif flag == "-e":
                        o = self._get_osint()
                        g = Graph()
                        o.pivot_email(target, g)
                        for node in g.nodes.values():
                            ctx.out(f"[{node.type}] {node.label}\n")
                            for k, v in node.properties.items():
                                if k == "_pivoted":
                                    continue
                                ctx.out(f"    {k}: {v}\n")
                    elif flag == "-p":
                        o = self._get_osint()
                        meta = o.lookup_phone(target)
                        for k, v in meta.items():
                            ctx.out(f"  {k:<12}  {v}\n")
                    elif flag == "-img":
                        o = self._get_osint()
                        path = ctx.resolve_path(target)
                        meta = o.extract_image_metadata(str(path))
                        for k, v in meta.items():
                            ctx.out(f"  {k:<12}  {v}\n")
                    else:
                        ctx.out(f"[osint] unknown flag: {flag}\n")
                except Exception:
                    ctx.out(traceback.format_exc())

            threading.Thread(target=worker, daemon=True).start()
            ctx.out(f"[osint] running {flag} {target}...\n")
            return 0

        T.register_command("osint", cmd_osint,
                           "osint <-u|-e|-d|-i|-p|-img> <target>")

        # ----- hop ----------------------------------------------------
        def cmd_hop(args, ctx):
            if not args or args[0] in ("-h", "--help"):
                ctx.out("usage: hop start|stop|status\n")
                return 0
            sub = args[0].lower()
            if sub == "start":
                self.after(0, self.start_iphopper)
                ctx.out("[hop] starting...\n")
            elif sub == "stop":
                self.after(0, self.stop_iphopper)
                ctx.out("[hop] stopping...\n")
            elif sub == "status":
                running = (self.hopper is not None
                           and self.hopper.is_running())
                ip = self.hopper.current_ip if running else None
                ctx.out(f"[hop] running={running} ip={ip}\n")
            else:
                ctx.out(f"[hop] unknown: {sub}\n")
                return 1
            return 0

        T.register_command("hop", cmd_hop, "hop start|stop|status")

        # ----- search -------------------------------------------------
        def cmd_search(args, ctx):
            if not args:
                ctx.out("usage: search <pattern> [path]\n")
                return 0
            pattern = args[0]
            root = ctx.resolve_path(args[1]) if len(args) > 1 else ctx.cwd

            def worker():
                try:
                    engine = FileSearchEngine(root)
                    hits = engine.search(pattern, search_type="all")
                    for r in hits[:200]:
                        p = r["path"] if isinstance(r, dict) else r
                        ctx.out(f"  {p}\n")
                    ctx.out(f"[search] {len(hits)} hits\n")
                except Exception:
                    ctx.out(traceback.format_exc())

            threading.Thread(target=worker, daemon=True).start()
            return 0

        T.register_command("search", cmd_search,
                           "search <pattern> [path]        file search")

        # ----- edit ---------------------------------------------------
        def cmd_edit(args, ctx):
            if not args:
                ctx.out("usage: edit <file>\n")
                return 0
            path = ctx.resolve_path(args[0])
            if not path.is_file():
                ctx.out(f"[edit] not a file: {path}\n")
                return 1
            self.after(0, lambda: self.open_decomp_in_code(path))
            ctx.out(f"[edit] opened {path}\n")
            return 0

        T.register_command("edit", cmd_edit,
                           "edit <file>                    open in code editor")

        # ----- binary -------------------------------------------------
        def cmd_binary(args, ctx):
            if not args:
                ctx.out("usage: binary <file>\n")
                return 0
            path = ctx.resolve_path(args[0])
            if not path.is_file():
                ctx.out(f"[binary] not a file: {path}\n")
                return 1
            self.after(0, lambda: self.open_universal_binary(path))
            ctx.out(f"[binary] opened {path}\n")
            return 0

        T.register_command("binary", cmd_binary,
                           "binary <file>                  open in hex viewer")

        # ----- explorer -----------------------------------------------
        def cmd_explorer(args, ctx):
            path = ctx.resolve_path(args[0]) if args else ctx.cwd
            if not path.exists():
                ctx.out(f"[explorer] not found: {path}\n")
                return 1
            try:
                if os.name == "nt":
                    if path.is_file():
                        subprocess.Popen(["explorer", "/select,", str(path)])
                    else:
                        subprocess.Popen(["explorer", str(path)])
                else:
                    subprocess.Popen(["xdg-open", str(path)])
                ctx.out(f"[explorer] {path}\n")
                return 0
            except Exception as e:
                ctx.out(f"[explorer] {e}\n")
                return 1

        T.register_command("explorer", cmd_explorer,
                           "explorer [path]                open in OS file manager")

        # ----- username -----------------------------------------------
        def cmd_username(args, ctx):
            if not args:
                ctx.out("usage: username <name>\n")
                return 0
            name = args[0]
            if self.username_checker is None:
                self.username_checker = UsernameChecker(
                    log_callback=self._username_log,
                    proxy=self._hopper_proxy())

            def worker():
                try:
                    hits = self.username_checker.check(name)
                    for h in hits:
                        ctx.out(f"  {h['site']:<20}  {h['url']}\n")
                    ctx.out(f"[username] {len(hits)} hits for '{name}'\n")
                except Exception:
                    ctx.out(traceback.format_exc())

            threading.Thread(target=worker, daemon=True).start()
            ctx.out(f"[username] checking '{name}'...\n")
            return 0

        T.register_command("username", cmd_username,
                           "username <name>                enumerate public profiles")

        # ----- graph --------------------------------------------------
        def cmd_graph(args, ctx):
            if self.osint_last_graph is None:
                ctx.out("[graph] no graph yet; run an osint command first\n")
                return 1
            g = self.osint_last_graph
            ctx.out(f"nodes: {len(g.nodes)}   edges: {len(g.edges)}\n")
            for node in sorted(g.nodes.values(),
                               key=lambda n: (n.type, n.label)):
                ctx.out(f"[{node.type}] {node.label}\n")
            return 0

        T.register_command("graph", cmd_graph,
                           "graph                          show last osint graph")

        # ----- saveasm ------------------------------------------------
        def cmd_saveasm(args, ctx):
            if not args:
                ctx.out("usage: saveasm <file>\n")
                return 0
            target = ctx.resolve_path(args[0])
            try:
                content = self.decomp_content.get(1.0, "end-1c")
            except Exception as e:
                ctx.out(f"[saveasm] {e}\n")
                return 1
            if not content.strip():
                ctx.out("[saveasm] decompiler pane is empty\n")
                return 1
            try:
                with open(target, "w", encoding="utf-8") as f:
                    f.write(content)
                ctx.out(f"[saveasm] wrote {target}\n")
                return 0
            except Exception as e:
                ctx.out(f"[saveasm] {e}\n")
                return 1

        T.register_command("saveasm", cmd_saveasm,
                           "saveasm <file>                 save decompiler pane")

        # ----- tabs ---------------------------------------------------
        def cmd_tabs(args, ctx):
            for tid in self.right.tabs():
                label = self.right.tab(tid, "text")
                marker = " *" if tid == self.right.select() else ""
                ctx.out(f"  {label}{marker}\n")
            return 0

        T.register_command("tabs", cmd_tabs,
                           "tabs                           list notebook tabs")

        # ----- wipe ---------------------------------------------------
        def cmd_wipe(args, ctx):
            ctx.out("\x0c")
            if args and args[0] in ("-h", "--all"):
                self._term_history = []
                self._term_history_idx = 0
            return 0

        T.register_command("wipe", cmd_wipe,
                           "wipe [-h]                      clear the pane")

    # ------------------------------------------------------------------
    # IPHopper
    # ------------------------------------------------------------------
    def _hopper_log(self, level, message):
        self.after(0, lambda: self._hopper_log_ui(level, message))

    def _hopper_log_ui(self, level, message):
        try:
            self.status_var.set(f"[hopper] {message}")
        except Exception:
            pass
        self._log_ui("hopper", level, message)

    def _hopper_set_interval(self):
        val = simpledialog.askinteger(
            "IPHopper", "Rotation interval (seconds, min 5):",
            initialvalue=10, minvalue=5, maxvalue=3600)
        return val or 10

    def start_iphopper(self):
        if self.hopper and self.hopper.is_running():
            messagebox.showinfo("IPHopper", "Already running.")
            return
        if not self.hopper:
            interval = self._hopper_set_interval()
            self.hopper = IPHopper(
                interval=interval,
                instance_count=8,
                circuit_lifetime=60,
                jitter=0.3,
                chain_tor=False,
                https_only=False,
                scrub_headers=True,
                log_callback=self._hopper_log,
            )
        tor_ok, priv_ok = self.hopper.dependencies_ok()
        if not tor_ok or not priv_ok:
            missing = []
            if not tor_ok:
                missing.append("tor")
            if not priv_ok:
                missing.append("privoxy")
            messagebox.showerror(
                "IPHopper",
                f"Missing: {', '.join(missing)}.\n\n"
                "Install them or set LAUREN_TOR_DIR / LAUREN_PRIVOXY_DIR.")
            return
        try:
            self.hopper.start()
        except IPHopperError as e:
            messagebox.showerror("IPHopper", str(e))
        except Exception as e:
            messagebox.showerror("IPHopper", f"Failed to start:\n{e}")

    def stop_iphopper(self):
        if self.hopper:
            self.hopper.stop()

    def _hopper_proxy(self):
        if self.hopper and self.hopper.is_running():
            return f"http://{self.hopper.proxy_endpoint}"
        return None

    # ------------------------------------------------------------------
    # OSINT
    # ------------------------------------------------------------------
    def _osint_log(self, level, message):
        self.after(0, lambda: self._osint_log_ui(level, message))

    def _osint_log_ui(self, level, message):
        try:
            self.status_var.set(f"[osint] {message}")
        except Exception:
            pass
        self._log_ui("osint", level, message)

    def _get_osint(self):
        if self.osint is None:
            self.osint = OSINT(log_callback=self._osint_log,
                               proxy=self._hopper_proxy())
        return self.osint

    def start_osint(self):
        target = simpledialog.askstring(
            "OSINT",
            "Domain, IP, username, email, phone, or path to an image:")
        if not target:
            return
        target = target.strip()
        if not target:
            return

        o = self._get_osint()

        if os.path.isfile(target):
            kind = "image"
        elif re.match(r"^\d+\.\d+\.\d+\.\d+$", target):
            kind = "ip"
        elif target.startswith("+") or re.match(r"^[\d\s\-()]{7,}$", target):
            kind = "phone"
        elif "@" in target:
            kind = "email"
        elif "." in target and not target.startswith("@"):
            kind = "domain"
        else:
            kind = "username"

        g = Graph()

        def worker():
            try:
                if kind == "image":
                    o.pivot_image(target, g)
                elif kind == "ip":
                    o.pivot_ip(target, g)
                elif kind == "phone":
                    o.pivot_phone(target, g)
                elif kind == "email":
                    o.pivot_email(target, g)
                elif kind == "domain":
                    o.pivot_domain(target, g)
                else:
                    o.pivot_username(target, g)

                o.pivot_expand(g, max_rounds=2)
                self.after(0, lambda: self._osint_done(target, g))
            except Exception:
                tb = traceback.format_exc()
                self.after(0, lambda: self._osint_fail(tb))

        threading.Thread(target=worker, name="OSINT", daemon=True).start()
        self._log_ui("osint", "info", f"Starting recon on {target} ({kind})")

    def _osint_fail(self, tb):
        self._log_ui("osint", "error", f"recon failed:\n{tb}")
        messagebox.showerror("OSINT", "Recon failed. See terminal for details.")

    def _osint_done(self, target, graph):
        self.osint_last_graph = graph
        text = format_graph_report(graph)

        win = tk.Toplevel(self)
        win.title(f"OSINT - {target}")
        win.geometry("1000x720")
        win.configure(bg="#000")

        txt = scrolledtext.ScrolledText(win, bg="#000", fg="#00ff41",
                                        font=("Consolas", 10))
        txt.pack(fill="both", expand=True, padx=10, pady=10)
        txt.insert("end", text)

        btn = tk.Frame(win, bg="#000")
        btn.pack(fill="x", pady=5)

        def save_json():
            path = filedialog.asksaveasfilename(
                defaultextension=".json",
                filetypes=[("JSON", "*.json"), ("All", "*.*")])
            if not path:
                return
            with open(path, "w", encoding="utf-8") as f:
                f.write(graph.to_json())

        def save_dot():
            path = filedialog.asksaveasfilename(
                defaultextension=".dot",
                filetypes=[("GraphViz DOT", "*.dot"), ("All", "*.*")])
            if not path:
                return
            with open(path, "w", encoding="utf-8") as f:
                f.write(graph.to_dot())

        tk.Button(btn, text="Save JSON", command=save_json,
                  bg="#006600", fg="white").pack(side="left", padx=5)
        tk.Button(btn, text="Save DOT", command=save_dot,
                  bg="#004466", fg="white").pack(side="left", padx=5)
        tk.Button(btn, text="Close", command=win.destroy,
                  bg="#660000", fg="white").pack(side="left", padx=5)

    # ------------------------------------------------------------------
    # Username check
    # ------------------------------------------------------------------
    def _username_log(self, level, message):
        self.after(0, lambda: self._username_log_ui(level, message))

    def _username_log_ui(self, level, message):
        self._log_ui("username", level, message)

    def start_username_check(self):
        username = simpledialog.askstring("Username Check", "Username:")
        if not username:
            return
        username = username.strip()
        if not username:
            return

        if self.username_checker is None:
            self.username_checker = UsernameChecker(
                log_callback=self._username_log,
                proxy=self._hopper_proxy(),
            )

        win = tk.Toplevel(self)
        win.title(f"Username: {username}")
        win.geometry("760x520")
        win.configure(bg="#000")
        txt = scrolledtext.ScrolledText(win, bg="#000", fg="#00ff41",
                                        font=("Consolas", 10))
        txt.pack(fill="both", expand=True, padx=10, pady=10)
        txt.insert("end", f"[*] Checking '{username}' across "
                          f"{len(self.username_checker.sites)} sites...\n\n")
        txt.see("end")

        def on_hit(result):
            line = f"[+] {result['site']:<20}  {result['url']}\n"
            self.after(0, lambda: (txt.insert("end", line), txt.see("end")))

        def on_complete(hits):
            def finish():
                if isinstance(hits, dict) and "error" in hits:
                    txt.insert("end", f"\n[-] {hits['error']}\n")
                else:
                    txt.insert("end", f"\n[*] Done. {len(hits)} hits.\n")
                txt.see("end")
            self.after(0, finish)

        self.username_checker.check_async(
            username, on_complete=on_complete, on_hit=on_hit)

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------
    def create_ui(self):
        header = tk.Frame(self, bg="#0a0a0a", height=60)
        header.pack(fill="x")
        tk.Label(header, text="LAUREN 2025", fg="#00ff41",
                 bg="#0a0a0a", font=("Consolas", 22, "bold")
                 ).pack(side="left", padx=20)

        toolbar = tk.Frame(self, bg="#000")
        toolbar.pack(fill="x", pady=5)

        def _btn(text, cmd, bg):
            tk.Button(toolbar, text=text, command=cmd,
                      bg=bg, fg="white").pack(side="left", padx=5)

        _btn("Sauvegarder (Ctrl+S)", self.save_current_file, "#00aa00")
        _btn("Rechercher (Ctrl+F)", self.show_search_dialog, "#0000aa")
        _btn("Décompiler Tout", self.decompile_universal, "#aa5500")
        _btn("OSINT", self.start_osint, "#005566")
        _btn("Username", self.start_username_check, "#004466")
        _btn("Start Hopper", self.start_iphopper, "#006600")
        _btn("Stop Hopper", self.stop_iphopper, "#660000")

        main = ttk.PanedWindow(self, orient="horizontal")
        main.pack(fill="both", expand=True, padx=10, pady=10)

        # Left pane
        left_frame = tk.Frame(main, bg="#000", width=300)
        left_frame.pack_propagate(False)

        tk.Label(left_frame, text="DISQUES", fg="#00ff41", bg="#000",
                 font=("Consolas", 12, "bold")).pack(anchor="w", padx=10, pady=5)
        self.disk_list = tk.Listbox(left_frame, bg="#111", fg="#00ff41",
                                    font=("Consolas", 11))
        self.disk_list.pack(fill="both", expand=True, padx=10)
        self.disk_list.bind("<<ListboxSelect>>", self.on_disk_select)

        tk.Label(left_frame, text="EXPLORATEUR", fg="#00ff41", bg="#000",
                 font=("Consolas", 12, "bold")).pack(anchor="w", padx=10,
                                                     pady=(20, 5))
        self.tree = ttk.Treeview(left_frame, show="tree")
        self.tree.pack(fill="both", expand=True, padx=10, pady=5)
        self.tree.drop_target_register(DND_FILES)
        self.tree.dnd_bind('<<Drop>>', self.on_drop)
        self.tree.bind("<Double-1>", self.on_double_click)
        self.tree.bind("<Button-3>", self.show_context_menu)

        # Right notebook
        self.right = ttk.Notebook(main)
        self.binary_editor = scrolledtext.ScrolledText(
            self.right, bg="#000", fg="#00ff41", font=("Courier", 10))
        self.decomp_frame = tk.Frame(self.right)
        self.code_editor = scrolledtext.ScrolledText(
            self.right, bg="#000", fg="#00ff41", font=("Consolas", 11))

        # Terminal tab: a Frame containing output pane + input line
        self.terminal = tk.Frame(self.right, bg="#000")

        self.terminal_text = scrolledtext.ScrolledText(
            self.terminal, bg="#000", fg="#00ff41", font=("Consolas", 11),
            insertbackground="#00ff41")
        self.terminal_text.pack(fill="both", expand=True)
        # Read-only: still selectable/copyable, but not editable.
        self.terminal_text.config(state="disabled")

        term_input_row = tk.Frame(self.terminal, bg="#0a0a0a")
        term_input_row.pack(fill="x", side="bottom")

        tk.Label(term_input_row, text=TERM_PROMPT,
                 fg="#00ff41", bg="#0a0a0a",
                 font=("Consolas", 11, "bold")).pack(side="left", padx=(6, 2))

        self.term_input_var = tk.StringVar()
        self.term_input = tk.Entry(
            term_input_row,
            textvariable=self.term_input_var,
            bg="#000", fg="#00ff41", insertbackground="#00ff41",
            font=("Consolas", 11), relief="flat")
        self.term_input.pack(side="left", fill="x", expand=True,
                             padx=(0, 6), pady=4)

        self.term_input.bind("<Return>", self._term_submit)
        self.term_input.bind("<Up>", self._term_history_prev)
        self.term_input.bind("<Down>", self._term_history_next)
        self.term_input.bind("<Control-c>", self._term_interrupt)

        self.pc_linux_frame = tk.Frame(self.right)

        self.right.add(self.binary_editor, text="Binaire")
        self.right.add(self.decomp_frame, text="Décompilateur")
        self.right.add(self.code_editor, text="Code")
        self.right.add(self.terminal, text="Terminal")
        self.right.add(self.pc_linux_frame, text="Ce PC & Linux")

        self.coloration = CodeColoration(self.code_editor)
        self.code_editor.bind('<KeyRelease>', self.on_code_change)

        # Decompiler pane
        decomp_paned = ttk.PanedWindow(self.decomp_frame, orient="horizontal")
        decomp_paned.pack(fill="both", expand=True)

        self.decomp_tree = ttk.Treeview(decomp_paned, show="tree")
        self.decomp_tree.bind("<Double-1>", self.on_decomp_double_click)
        self.decomp_tree.bind("<Button-3>", self.show_decomp_context_menu)

        self.jumps_pane = tk.Frame(decomp_paned, bg="#111")
        self.jumps_list = tk.Listbox(self.jumps_pane, bg="#111", fg="#00ff41",
                                     font=("Consolas", 10), width=40,
                                     justify="left")
        self.jumps_list.pack(side="left", fill="both", expand=True)
        self.jumps_list.bind("<Button-3>", self.show_jumps_context_menu)

        self.decomp_content = scrolledtext.ScrolledText(
            decomp_paned, bg="#000", fg="#00ff41", font=("Consolas", 11))
        self.decomp_coloration = CodeColoration(self.decomp_content)

        decomp_paned.add(self.decomp_tree, weight=1)
        decomp_paned.add(self.jumps_pane, weight=1)
        decomp_paned.add(self.decomp_content, weight=4)

        # PC & Linux
        pc_linux_paned = ttk.PanedWindow(self.pc_linux_frame, orient="horizontal")
        pc_linux_paned.pack(fill="both", expand=True)
        self.pc_linux_tree = ttk.Treeview(pc_linux_paned, show="tree")
        self.pc_linux_tree.bind("<Double-1>", self.on_pc_linux_double_click)
        self.pc_linux_tree.bind("<Button-3>", self.show_context_menu)
        self.pc_linux_content = scrolledtext.ScrolledText(
            pc_linux_paned, bg="#000", fg="#00ff41", font=("Consolas", 11))
        pc_linux_paned.add(self.pc_linux_tree, weight=1)
        pc_linux_paned.add(self.pc_linux_content, weight=3)

        main.add(left_frame, weight=1)
        main.add(self.right, weight=4)

        # Status bar
        self.status_var = tk.StringVar(value="Ready")
        status = tk.Label(self, textvariable=self.status_var,
                          fg="#00ff41", bg="#0a0a0a", anchor="w",
                          font=("Consolas", 10))
        status.pack(fill="x", side="bottom")

        self.binary_editor.bind("<KeyRelease>", self.mark_modified)
        self.code_editor.bind("<KeyRelease>", self.mark_modified)

        self.load_path(self.current_path)

    def show_jumps_context_menu(self, event):
        menu = tk.Menu(self, tearoff=0, bg="#000", fg="#00ff41")
        menu.add_command(label="Copy",
                         command=lambda: self.jumps_list.event_generate("<<Copy>>"))
        menu.add_command(label="Select All",
                         command=lambda: self.jumps_list.selection_set(0, "end"))
        menu.tk_popup(event.x_root, event.y_root)

    # ------------------------------------------------------------------
    # Decompiler
    # ------------------------------------------------------------------
    def decompile_universal(self):
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo("Erreur", "Sélectionnez un fichier.")
            return
        item = selection[0]
        values = self.tree.item(item).get("values") or []
        if not values:
            return
        file_path = Path(values[0])
        if not file_path.exists() or file_path.is_dir():
            messagebox.showinfo("Erreur", "Sélectionnez un fichier, pas un dossier.")
            return

        try:
            self.right.select(self.decomp_frame)
        except Exception:
            pass

        self._stream_cancel()
        self.decomp_tree.delete(*self.decomp_tree.get_children())
        self.decomp_content.delete(1.0, "end")
        self.jumps_list.delete(0, "end")

        if not self.decompiler:
            self.decompiler = EnhancedDecompiler(mode='x64', backend='both')
        self.decompiler.comments = {}

        self.decomp_content.insert("end", f"[*] Streaming: {file_path.name}\n")
        self.decomp_content.see("end")

        try:
            session = self.decompiler.start_streaming(str(file_path))
        except Exception:
            self.decomp_content.insert(
                "end", f"[-] ERROR opening file:\n{traceback.format_exc()}\n")
            return

        if session is None:
            messagebox.showerror("Erreur", "Impossible de lire le fichier.")
            return

        self.decomp_content.insert("end",
                                   f"[*] Mode: {self.decompiler.mode}, "
                                   f"Backend: {session.mode}\n")
        if self.decompiler.pe_sections:
            for s in self.decompiler.pe_sections:
                self.decomp_content.insert(
                    "end",
                    f"[*] Section {s['name']:8s} VA=0x{s['va']:X} "
                    f"size=0x{s['raw_size']:X}\n")
        self.decomp_content.insert("end", "\n")
        self.decomp_content.see("end")

        token = object()
        self._stream_token = token
        self._stream_session = session
        self._stream_all = []
        self._stream_rendered = 0
        self._stream_last_ms_per_insn = 0.0

        self._stream_tick(token)

    def _stream_cancel(self):
        self._stream_token = None
        self._stream_session = None
        self._stream_all = None
        self._stream_rendered = 0
        self._stream_last_ms_per_insn = 0.0

    def _stream_tick(self, token):
        if token is not self._stream_token:
            return
        session = self._stream_session
        if session is None:
            return
        if session.done:
            self._stream_finish(token)
            return

        TARGET_MS = 1500
        if self._stream_last_ms_per_insn <= 0:
            chunk = 50_000
        else:
            chunk = int(TARGET_MS / self._stream_last_ms_per_insn)
            chunk = max(500, min(100_000, chunk))

        t0 = time.time()
        try:
            new = session.step(chunk_size=chunk)
        except Exception:
            self._stream_fail(token, traceback.format_exc())
            return
        elapsed = time.time() - t0

        if new:
            self._stream_last_ms_per_insn = (elapsed * 1000.0) / max(1, len(new))
            self._stream_all.extend(new)
            try:
                self._stream_render_chunk(new)
            except Exception:
                self._stream_fail(token, traceback.format_exc())
                return

        if session.done:
            self._stream_finish(token)
            return

        delay_ms = max(100, 2000 - int(elapsed * 1000))
        self.after(delay_ms, lambda t=token: self._stream_tick(t))

    def _stream_render_chunk(self, new_items):
        MAX_RENDERED = 200_000
        if self._stream_rendered < MAX_RENDERED:
            room = MAX_RENDERED - self._stream_rendered
            to_show = new_items[:room]
            if to_show:
                lines = [f"0x{a:08X}:  {m}  {o}" for (a, m, o) in to_show]
                self.decomp_content.insert("end", "\n".join(lines) + "\n")
                self._stream_rendered += len(to_show)
            if self._stream_rendered >= MAX_RENDERED:
                self.decomp_content.insert(
                    "end",
                    "\n[...] display cap reached; decoding continues...\n")
        self.decomp_content.insert(
            "end", f"[*] {len(self._stream_all)} instructions streamed...\n")
        self.decomp_content.see("end")
        self.update_idletasks()

    def _stream_finish(self, token):
        if token is not self._stream_token:
            return
        self.decomp_content.insert(
            "end", "\n[*] Decode done. Running analysis...\n")
        self.decomp_content.see("end")
        self.update_idletasks()

        try:
            self.decompiler.finish_streaming(self._stream_all)
        except Exception:
            self._stream_fail(token, traceback.format_exc())
            return

        try:
            self._populate_decomp_tree(self._stream_all)
        except Exception:
            self._stream_fail(token, traceback.format_exc())
            return

        try:
            rendered = self.decompiler.render(with_comments=True)
            self.decomp_content.delete(1.0, "end")
            self.decomp_content.insert("end", rendered)
            self.decomp_content.see("end")
            if self.decomp_coloration:
                self.decomp_coloration.highlight(rendered)
        except Exception:
            pass

        try:
            arrow_text = self.decompiler.get_arrow_column()
        except Exception:
            arrow_text = []
        self.jumps_list.delete(0, "end")
        for line in arrow_text:
            self.jumps_list.insert("end", line)

        total = len(self._stream_all)
        self.decomp_content.insert(
            "end", f"\n[+] Done. {total} instructions.\n")
        self.decomp_content.see("end")
        self._stream_cancel()

    def _stream_fail(self, token, tb):
        if token is not self._stream_token:
            return
        self.decomp_content.insert("end", f"\n[-] ERROR:\n{tb}\n")
        self.decomp_content.see("end")
        self._stream_cancel()

    def _populate_decomp_tree(self, instructions):
        self.decomp_tree.delete(*self.decomp_tree.get_children())

        functions = getattr(self.decompiler, 'functions', None) or {}
        if functions:
            func_node = self.decomp_tree.insert(
                "", "end", text="Functions", open=True)

            def _sort_key(kv):
                start = kv[1][0]
                return (start is None, start or 0)

            for name, (start, end) in sorted(functions.items(), key=_sort_key):
                if start is None:
                    continue
                if end is None:
                    text = f"{name} (0x{start:08X}-???)"
                    end_val = 0
                else:
                    text = f"{name} (0x{start:08X}-0x{end:08X})"
                    end_val = end
                self.decomp_tree.insert(
                    func_node, "end", text=text,
                    values=("func", start, end_val))

        full_node = self.decomp_tree.insert(
            "", "end", text="Full Disassembly", open=True)
        self.decomp_tree.insert(
            full_node, "end", text="All Instructions",
            values=("asm", 0, len(instructions)))

        bbs = getattr(self.decompiler, 'basic_blocks', None) or []
        if bbs:
            bb_node = self.decomp_tree.insert(
                "", "end", text="Basic Blocks", open=True)
            shown = 0
            for idx, pair in enumerate(bbs):
                if not pair or len(pair) < 2:
                    continue
                start, end = pair[0], pair[1]
                if start is None or end is None:
                    continue
                self.decomp_tree.insert(
                    bb_node, "end",
                    text=f"Block #{idx + 1}: 0x{start:08X}-0x{end:08X}",
                    values=("bb", start, end))
                shown += 1
            if shown == 0:
                self.decomp_tree.delete(bb_node)

    def on_decomp_double_click(self, event):
        selection = self.decomp_tree.selection()
        if not selection:
            return
        item = selection[0]
        values = self.decomp_tree.item(item).get("values") or []
        if not values:
            return
        first = values[0]
        if not isinstance(first, str) or first in ('func', 'bb', 'asm'):
            return
        path = Path(first)
        if path.is_dir():
            if not self.decomp_tree.get_children(item):
                self._load_decomp_explorer(str(path), item)
            return
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            self.code_editor.delete(1.0, "end")
            self.code_editor.insert("end", content)
            self.current_file = path
            self.apply_highlight()
            self.right.select(self.code_editor)
        except Exception:
            self.open_universal_binary(path)
            self.right.select(self.binary_editor)

    def show_decomp_context_menu(self, event):
        selection = self.decomp_tree.selection()
        if not selection:
            return
        item = selection[0]
        values = self.decomp_tree.item(item).get("values") or []
        if not values:
            return
        first = values[0]
        if not isinstance(first, str) or first in ('func', 'bb', 'asm'):
            return
        path = Path(first)
        menu = tk.Menu(self, tearoff=0, bg="#000", fg="#00ff41")
        menu.add_command(label="Ouvrir dans l'éditeur",
                         command=lambda p=path: self.open_decomp_in_code(p))
        menu.add_command(
            label="Ouvrir en binaire",
            command=lambda p=path: (self.open_universal_binary(p),
                                    self.right.select(self.binary_editor)))
        menu.add_separator()
        menu.add_command(label="Copier le chemin",
                         command=lambda p=path: self.clipboard_append(str(p)))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _load_decomp_explorer(self, root, parent=""):
        try:
            for entry in sorted(os.listdir(root)):
                full = os.path.join(root, entry)
                icon = "D" if os.path.isdir(full) else "F"
                node = self.decomp_tree.insert(
                    parent, "end", text=f"[{icon}] {entry}", values=(full,))
                if os.path.isdir(full):
                    self.decomp_tree.insert(node, "end")
        except Exception as e:
            self.decomp_content.insert("end", f"Erreur : {e}\n")

    def open_decomp_in_code(self, path: Path):
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            self.code_editor.delete(1.0, 'end')
            self.code_editor.insert('end', content)
            self.current_file = path
            self.apply_highlight()
            self.right.select(self.code_editor)
            self.file_modified = False
            self.update_tab_title()
        except Exception as e:
            messagebox.showerror('Erreur', f"Impossible d'ouvrir: {e}")

    def save_decomp_asm(self):
        content = self.decomp_content.get(1.0, "end-1c")
        if not content.strip():
            messagebox.showinfo("Info", "Nothing to save")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".asm",
            filetypes=[("ASM files", "*.asm"), ("All files", "*.*")])
        if path:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(content)
            messagebox.showinfo("Saved", f"Saved to {path}")

    def decompile_selected(self):
        if len(self.selected_items) != 1:
            messagebox.showinfo("Erreur", "Sélectionne un seul fichier")
            return
        self.current_file = self.selected_items[0]
        self.decompile_universal()

    # ------------------------------------------------------------------
    # Code editor helpers
    # ------------------------------------------------------------------
    def on_code_change(self, event=None):
        self.mark_modified(event)
        if hasattr(self, '_highlight_after_id'):
            self.after_cancel(self._highlight_after_id)
        self._highlight_after_id = self.after(500, self.apply_highlight)

    def apply_highlight(self):
        if self.coloration and self.current_file:
            content = self.code_editor.get(1.0, 'end-1c')
            self.coloration.highlight(content)

    def mark_modified(self, event=None):
        self.file_modified = True
        self.update_tab_title()

    def update_tab_title(self):
        tab_id = self.right.select()
        if tab_id is None:
            return
        tab_text = self.right.tab(tab_id, "text")
        if self.file_modified and not tab_text.endswith("*"):
            self.right.tab(tab_id, text=tab_text + " *")
        elif not self.file_modified and tab_text.endswith("*"):
            self.right.tab(tab_id, text=tab_text[:-2])

    def save_current_file(self):
        if not self.current_file:
            return
        active_tab = self.right.tab(self.right.select(), "text")
        try:
            if "Code" in active_tab:
                content = self.code_editor.get(1.0, "end-1c")
                with open(self.current_file, "w", encoding="utf-8") as f:
                    f.write(content)
                self.file_modified = False
                self.update_tab_title()
                messagebox.showinfo("Sauvegardé", f"{self.current_file.name} sauvegardé")
        except Exception as e:
            messagebox.showerror("Erreur", str(e))

    # ------------------------------------------------------------------
    # File search
    # ------------------------------------------------------------------
    def show_search_dialog(self):
        dialog = tk.Toplevel(self)
        dialog.title("Recherche Avancée")
        dialog.geometry("600x500")
        dialog.configure(bg="#000")
        frame = tk.Frame(dialog, bg="#111")
        frame.pack(fill="both", expand=True, padx=10, pady=10)

        tk.Label(frame, text="Motif:", fg="#00ff41", bg="#111"
                 ).grid(row=0, column=0, sticky="w", pady=5)
        pattern_entry = tk.Entry(frame, width=40, bg="#222", fg="#00ff41",
                                 insertbackground="#00ff41")
        pattern_entry.grid(row=0, column=1, pady=5, padx=5)

        tk.Label(frame, text="Type:", fg="#00ff41", bg="#111"
                 ).grid(row=1, column=0, sticky="w", pady=5)
        search_type = ttk.Combobox(frame, values=['all', 'files', 'folders'],
                                   width=37)
        search_type.set('all')
        search_type.grid(row=1, column=1, pady=5, padx=5)

        content_var = tk.BooleanVar()
        tk.Checkbutton(frame, text="Rechercher dans le contenu",
                       variable=content_var, bg="#111", fg="#00ff41",
                       selectcolor="#000"
                       ).grid(row=2, column=0, columnspan=2, sticky="w", pady=5)

        case_var = tk.BooleanVar()
        tk.Checkbutton(frame, text="Respecter la casse",
                       variable=case_var, bg="#111", fg="#00ff41",
                       selectcolor="#000"
                       ).grid(row=3, column=0, columnspan=2, sticky="w", pady=5)

        tk.Label(frame, text="Résultats:", fg="#00ff41", bg="#111"
                 ).grid(row=6, column=0, columnspan=2, sticky="w", pady=(10, 0))
        results_frame = tk.Frame(frame, bg="#111")
        results_frame.grid(row=7, column=0, columnspan=2, sticky="nsew", pady=5)
        results_list = tk.Listbox(results_frame, bg="#222", fg="#00ff41",
                                  height=10)
        results_list.pack(side="left", fill="both", expand=True)
        sb = tk.Scrollbar(results_frame)
        sb.pack(side="right", fill="y")
        results_list.config(yscrollcommand=sb.set)
        sb.config(command=results_list.yview)

        status_label = tk.Label(frame, text="", fg="#00ff41", bg="#111")
        status_label.grid(row=8, column=0, columnspan=2, sticky="ew", pady=5)
        btn_frame = tk.Frame(frame, bg="#111")
        btn_frame.grid(row=9, column=0, columnspan=2, pady=10)

        def do_search():
            results_list.delete(0, 'end')
            status_label.config(text="Recherche en cours...")

            def search_thread():
                self.search_engine = FileSearchEngine(
                    self.current_path,
                    callback=lambda count, path: self.after(
                        0, lambda: self.update_search_results(
                            results_list, status_label, count, path)))
                if pattern_entry.get():
                    results = self.search_engine.search(
                        pattern_entry.get(),
                        search_type=search_type.get(),
                        content_search=content_var.get(),
                        case_sensitive=case_var.get())
                else:
                    results = []
                self.after(0, lambda: status_label.config(
                    text=f"Terminée: {len(results)} résultats"))
            threading.Thread(target=search_thread, daemon=True).start()

        tk.Button(btn_frame, text="Rechercher", command=do_search,
                  bg="#00aa00", fg="white").pack(side="left", padx=5)
        tk.Button(btn_frame, text="Fermer", command=dialog.destroy,
                  bg="#555555", fg="white").pack(side="left", padx=5)

        frame.grid_rowconfigure(7, weight=1)
        frame.grid_columnconfigure(1, weight=1)

    def update_search_results(self, listbox, status_label, count, path):
        try:
            if path.is_file():
                size_str = self._format_size(path.stat().st_size)
                listbox.insert('end', f"{size_str} : {path}")
            else:
                listbox.insert('end', f"DIR : {path}")
            status_label.config(text=f"Trouvés: {count}")
            listbox.see('end')
        except Exception:
            pass

    def _format_size(self, size):
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024.0:
                return f"{size:.1f} {unit}"
            size /= 1024.0
        return f"{size:.1f} PB"

    # ------------------------------------------------------------------
    # Explorer
    # ------------------------------------------------------------------
    def load_disks(self):
        self.disk_list.delete(0, "end")
        self.disk_paths = []
        for letter in string.ascii_uppercase:
            path = f"{letter}:\\"
            if os.path.exists(path):
                try:
                    usage = shutil.disk_usage(path)
                    free_gb = usage.free // (1024 ** 3)
                    total_gb = usage.total // (1024 ** 3)
                    self.disk_list.insert(
                        "end", f"{letter}:\\ - {free_gb}/{total_gb} Go libre")
                    self.disk_paths.append(path)
                except Exception:
                    self.disk_list.insert("end", f"{letter}:\\ (inaccessible)")
                    self.disk_paths.append(path)

    def on_disk_select(self, event):
        sel = self.disk_list.curselection()
        if not sel:
            return
        idx = sel[0]
        try:
            drive = self.disk_paths[idx]
        except Exception:
            selected = self.disk_list.get(idx)
            drive = selected[:2] + "\\"
        self.load_path(drive)

    def load_path(self, path_str):
        path = Path(path_str)
        if not path.exists():
            messagebox.showerror("Erreur", "Chemin inaccessible")
            return
        self.current_path = path
        self.title(f"LAUREN 2025 -> {path}")
        self.tree.delete(*self.tree.get_children())
        try:
            items = sorted(path.iterdir(),
                           key=lambda x: (not x.is_dir(), x.name.lower()))
            for item in items:
                icon = "[D]" if item.is_dir() else "[F]"
                self.tree.insert("", "end", text=f"{icon} {item.name}",
                                 values=(str(item),))
        except PermissionError:
            self.tree.insert("", "end", text="Accès refusé")
        except Exception as e:
            self.tree.insert("", "end", text=f"Erreur : {e}")

    def on_double_click(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        val = self.tree.item(sel[0])["values"][0]
        path = Path(val)
        if path.is_dir():
            self.load_path(path)
        else:
            self.open_universal_binary(path)

    def on_drop(self, event):
        for p in self.tree.tk.splitlist(event.data):
            shutil.copy(p.strip("{}"), self.current_path)
        self.load_path(self.current_path)

    def show_context_menu(self, event):
        selection = self.tree.selection()
        if not selection:
            return
        self.selected_items = [Path(self.tree.item(i)["values"][0])
                               for i in selection]
        menu = tk.Menu(self, tearoff=0, bg="#000", fg="#00ff41")
        menu.add_command(label="Copier", command=self.copy_items)
        menu.add_command(label="Couper", command=self.cut_items)
        menu.add_command(label="Coller ici", command=self.paste_items)
        menu.add_separator()
        menu.add_command(label="Supprimer définitivement", command=self.delete_items)
        menu.add_command(label="Renommer", command=self.rename_item)
        menu.add_separator()
        menu.add_command(label="Exécuter", command=self.execute_item)
        menu.add_command(label="Ouvrir en binaire", command=self.open_binary_selected)
        menu.add_command(label="Ouvrir en code", command=self.open_code_selected)
        menu.add_command(label="Décompiler", command=self.decompile_selected)
        menu.add_command(label="Décompiler universel", command=self.decompile_universal)
        menu.tk_popup(event.x_root, event.y_root)

    def copy_items(self):
        self.clipboard = self.selected_items[:]
        self.cut_mode = False

    def cut_items(self):
        self.clipboard = self.selected_items[:]
        self.cut_mode = True

    def paste_items(self):
        if not self.clipboard:
            return
        for item in self.clipboard:
            try:
                dest = self.current_path / item.name
                if self.cut_mode:
                    shutil.move(str(item), str(dest))
                else:
                    if item.is_dir():
                        shutil.copytree(str(item), str(dest))
                    else:
                        shutil.copy2(str(item), str(dest))
            except Exception:
                pass
        if self.cut_mode:
            self.clipboard = []
        self.load_path(self.current_path)

    def delete_items(self):
        for item in self.selected_items:
            try:
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()
            except Exception:
                pass
        self.load_path(self.current_path)

    def rename_item(self):
        if len(self.selected_items) == 1:
            old = self.selected_items[0]
            new = simpledialog.askstring("Renommer", "Nouveau nom :",
                                         initialvalue=old.name)
            if new:
                old.rename(old.parent / new)
                self.load_path(self.current_path)

    def execute_item(self):
        if len(self.selected_items) == 1:
            os.startfile(str(self.selected_items[0]))

    def open_binary_selected(self):
        if len(self.selected_items) == 1:
            self.open_universal_binary(self.selected_items[0])

    def open_code_selected(self):
        if len(self.selected_items) == 1:
            path = self.selected_items[0]
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                self.code_editor.delete(1.0, "end")
                self.code_editor.insert("end", content)
                self.current_file = path
                self.apply_highlight()
            except Exception:
                pass

    def load_pc_linux(self):
        self.pc_linux_content.delete(1.0, "end")
        self.pc_linux_content.insert("end", "Ce PC & Linux\n")
        self.pc_linux_content.insert("end", "=" * 80 + "\n")
        self.pc_linux_tree.delete(*self.pc_linux_tree.get_children())
        root_node = self.pc_linux_tree.insert("", "end",
                                              text="Ce PC & Linux", open=True)
        windows_node = self.pc_linux_tree.insert(root_node, "end",
                                                 text="Disques Windows",
                                                 open=True)
        for letter in string.ascii_uppercase:
            drive = f"{letter}:\\"
            if os.path.exists(drive):
                try:
                    usage = shutil.disk_usage(drive)
                    free_gb = usage.free // (1024 ** 3)
                    total_gb = usage.total // (1024 ** 3)
                    name = f"Disque local ({letter}:) - {free_gb} / {total_gb} Go"
                    self.pc_linux_tree.insert(windows_node, "end", text=name,
                                              values=(drive,))
                except Exception:
                    self.pc_linux_tree.insert(windows_node, "end",
                                              text=f"{letter}:\\ (inaccessible)",
                                              values=(drive,))

    def on_pc_linux_double_click(self, event):
        selection = self.pc_linux_tree.selection()
        if not selection:
            return
        item = selection[0]
        values = self.pc_linux_tree.item(item)["values"]
        if values:
            self.load_path(values[0])

    def open_universal_binary(self, path):
        try:
            p = Path(path)
            if not p.exists():
                messagebox.showerror("Erreur", "Fichier introuvable")
                return
            size = p.stat().st_size
            max_load = 10 * 1024 * 1024
            if size > max_load:
                with open(p, 'rb') as f:
                    data = f.read(65536)
                self.binary_editor.delete(1.0, 'end')
                self.binary_editor.insert(
                    'end',
                    f"Fichier volumineux ({size} octets). Début en hex:\n\n")
                lines = []
                for i in range(0, len(data), 16):
                    chunk = data[i:i + 16]
                    hexpart = ' '.join(f"{b:02x}" for b in chunk)
                    asc = ''.join((chr(b) if 32 <= b < 127 else '.')
                                  for b in chunk)
                    lines.append(f"{i:08x}: {hexpart:<48} {asc}")
                self.binary_editor.insert('end', '\n'.join(lines))
                self.current_file = p
                self.right.select(self.binary_editor)
                return

            with open(p, 'rb') as f:
                data = f.read()
            is_text = False
            try:
                text = data.decode('utf-8')
                ctrl = sum(1 for c in text
                           if ord(c) < 32 and c not in '\r\n\t')
                if ctrl / max(1, len(text)) < 0.05:
                    is_text = True
            except Exception:
                is_text = False

            if is_text:
                self.code_editor.delete(1.0, 'end')
                self.code_editor.insert('end', text)
                self.current_file = p
                self.apply_highlight()
                self.right.select(self.code_editor)
                return

            self.binary_editor.delete(1.0, 'end')
            lines = []
            for i in range(0, min(len(data), 200000), 16):
                chunk = data[i:i + 16]
                hexpart = ' '.join(f"{b:02x}" for b in chunk)
                asc = ''.join((chr(b) if 32 <= b < 127 else '.') for b in chunk)
                lines.append(f"{i:08x}: {hexpart:<48} {asc}")
            display = '\n'.join(lines)
            if len(data) > 200000:
                display += "\n... (truncated)"
            self.binary_editor.insert('end', display)
            self.current_file = p
            self.right.select(self.binary_editor)
        except Exception as e:
            messagebox.showerror("Erreur", f"Impossible d'ouvrir: {e}")

    def refresh_current(self):
        if self.current_path:
            self.load_path(self.current_path)

    # ------------------------------------------------------------------
    # Shutdown
    # ------------------------------------------------------------------
    def _on_close(self):
        if getattr(self, "hopper", None):
            try:
                self.hopper.stop()
            except Exception:
                pass
        if hasattr(self, 'extract_dir') and self.extract_dir \
           and os.path.exists(self.extract_dir):
            keep = messagebox.askyesno(
                "Garder ?", f"Garder le dossier décompilé ?\n{self.extract_dir}")
            if not keep:
                try:
                    shutil.rmtree(self.extract_dir)
                except Exception:
                    pass
        self.destroy()


if __name__ == "__main__":
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("not admin")
    app = Lauren2025()
    app.mainloop()
