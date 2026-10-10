"""
miscellaneous/Terminal/commands.py

Every terminal command.

Three registration functions:

    register_builtins(terminal)
        Shell-like commands. Called automatically by Terminal.__init__.

    register_lauren_commands(terminal, lauren)
        Commands that need the Lauren app instance.

    register_fuzzer_commands(terminal, lauren)
        Fuzzer commands.
"""

import fnmatch
import getpass
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path

# Lauren packages
from Decompiler import EnhancedDecompiler
from Intelligence.Osint import OSINT, Graph, format_graph_report
from Intelligence.UsernameCheck import UsernameChecker
from miscellaneous.FileSearchEngine import FileSearchEngine

# Fuzzer package
from Fuzzer.harness import Harness
from Fuzzer.ioctl import IoctlStrategies
from Fuzzer.filefuzz import FileFuzzer
from Fuzzer import crash as crash_mod
from Fuzzer import report as report_mod
from Fuzzer import kernelfuzz
from Fuzzer.KnowledgeBase import KnowledgeBase, DISCLAIMER


# ---------------------------------------------------------------------------
# Magic bytes for the `file` command
# ---------------------------------------------------------------------------
_MAGIC = [
    (b"MZ",                    "DOS/Windows executable"),
    (b"\x7fELF",               "ELF executable"),
    (b"PK\x03\x04",            "ZIP archive"),
    (b"\x1f\x8b",              "gzip compressed"),
    (b"BZh",                   "bzip2 compressed"),
    (b"\xfd7zXZ\x00",          "XZ compressed"),
    (b"%PDF",                  "PDF document"),
    (b"\x89PNG\r\n\x1a\n",     "PNG image"),
    (b"\xff\xd8\xff",          "JPEG image"),
    (b"GIF87a",                "GIF image"),
    (b"GIF89a",                "GIF image"),
    (b"BM",                    "BMP image"),
    (b"RIFF",                  "RIFF container"),
    (b"OggS",                  "Ogg stream"),
    (b"ID3",                   "MP3 audio"),
    (b"fLaC",                  "FLAC audio"),
    (b"\xca\xfe\xba\xbe",      "Mach-O / Java class"),
    (b"SQLite format 3\x00",   "SQLite database"),
    (b"Rar!\x1a\x07",          "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c",    "7-Zip archive"),
]


# ===========================================================================
# Built-in shell-like commands
# ===========================================================================
def register_builtins(terminal):
    """Register every shell-like command on `terminal`."""

    # -- navigation ------------------------------------------------------
    def cmd_cd(args, ctx):
        target = args[0] if args else str(Path.home())
        if ctx.cd(target):
            ctx.out(f"[terminal] cwd is now {ctx.cwd}\n")
        return 0

    def cmd_pwd(args, ctx):
        ctx.out(f"{ctx.cwd}\n")
        return 0

    def cmd_clear(args, ctx):
        ctx.out("\x0c")
        return 0

    def cmd_help(args, ctx):
        topic = args[0].lower() if args else ""
        entries = ctx.list_commands()
        if topic:
            for name, (_h, line) in entries:
                if name == topic:
                    ctx.out(f"  {line}\n")
                    return 0
            ctx.out(f"[help] unknown command: {topic}\n")
            return 1
        ctx.out("Commands:\n")
        for name, (_h, line) in entries:
            ctx.out(f"  {line}\n")
        return 0

    def cmd_exit(args, ctx):
        ctx.out("[terminal] exit\n")
        return 0

    # -- text / file inspection -----------------------------------------
    def cmd_cat(args, ctx):
        if not args:
            ctx.out("usage: cat <file>\n")
            return 0
        p = ctx.resolve_path(args[0])
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    ctx.out(line)
            return 0
        except Exception as e:
            ctx.out(f"[cat] {e}\n")
            return 1

    def cmd_head(args, ctx):
        if not args:
            ctx.out("usage: head <file> [n=10]\n")
            return 0
        n = 10
        if len(args) >= 2 and args[1].isdigit():
            n = int(args[1])
        p = ctx.resolve_path(args[0])
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for i, line in enumerate(f):
                    if i >= n:
                        break
                    ctx.out(line)
            return 0
        except Exception as e:
            ctx.out(f"[head] {e}\n")
            return 1

    def cmd_tail(args, ctx):
        if not args:
            ctx.out("usage: tail <file> [n=10]\n")
            return 0
        n = 10
        if len(args) >= 2 and args[1].isdigit():
            n = int(args[1])
        p = ctx.resolve_path(args[0])
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
            for line in lines[-n:]:
                ctx.out(line)
            return 0
        except Exception as e:
            ctx.out(f"[tail] {e}\n")
            return 1

    def cmd_wc(args, ctx):
        if not args:
            ctx.out("usage: wc <file>\n")
            return 0
        p = ctx.resolve_path(args[0])
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                data = f.read()
            ctx.out(f"{len(data.splitlines()):>8} lines\n")
            ctx.out(f"{len(data.split()):>8} words\n")
            ctx.out(f"{len(data):>8} chars\n")
            return 0
        except Exception as e:
            ctx.out(f"[wc] {e}\n")
            return 1

    def cmd_echo(args, ctx):
        try:
            tokens = shlex.split(" ".join(args), posix=(os.name != "nt"))
        except ValueError:
            tokens = args
        ctx.out(" ".join(tokens) + "\n")
        return 0

    def cmd_grep(args, ctx):
        if len(args) < 2:
            ctx.out("usage: grep [-i] <pattern> <file-or-dir>\n")
            return 0
        case_insensitive = False
        if args and args[0].lower() == "-i":
            case_insensitive = True
            args = args[1:]
        if len(args) < 2:
            ctx.out("usage: grep [-i] <pattern> <file-or-dir>\n")
            return 0

        pattern, target = args[0], args[1]
        root = ctx.resolve_path(target)

        flags = re.IGNORECASE if case_insensitive else 0
        try:
            rx = re.compile(pattern, flags)
        except re.error as e:
            ctx.out(f"[grep] bad pattern: {e}\n")
            return 1

        hits = 0
        if root.is_file():
            files = [root]
        else:
            files = [p for p in root.rglob("*") if p.is_file()]

        for f in files:
            try:
                with open(f, "r", encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        if rx.search(line):
                            ctx.out(f"{f}:{i}: {line.rstrip()}\n")
                            hits += 1
                            if hits >= 200:
                                ctx.out("... (truncated)\n")
                                return 0
            except Exception:
                continue
        ctx.out(f"[grep] {hits} matches\n")
        return 0

    def cmd_find(args, ctx):
        if not args:
            ctx.out("usage: find <pattern> [path]\n")
            return 0
        pattern = args[0]
        root = ctx.resolve_path(args[1]) if len(args) > 1 else ctx.cwd

        hits = 0
        for p in root.rglob("*"):
            if fnmatch.fnmatch(p.name, pattern):
                ctx.out(f"{p}\n")
                hits += 1
                if hits >= 500:
                    ctx.out("... (truncated)\n")
                    break
        ctx.out(f"[find] {hits} matches\n")
        return 0

    def cmd_hash(args, ctx):
        if not args:
            ctx.out("usage: hash <file> [md5|sha1|sha256|sha512]\n")
            return 0
        algo = "sha256"
        targets = list(args)
        if targets[-1].lower() in ("md5", "sha1", "sha256", "sha512"):
            algo = targets.pop().lower()
        for t in targets:
            p = ctx.resolve_path(t)
            if not p.is_file():
                ctx.out(f"[hash] not a file: {p}\n")
                continue
            try:
                h = hashlib.new(algo)
                with open(p, "rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        h.update(chunk)
                ctx.out(f"{h.hexdigest()}  {p.name}\n")
            except Exception as e:
                ctx.out(f"[hash] {e}\n")
        return 0

    def cmd_hexdump(args, ctx):
        if not args:
            ctx.out("usage: hexdump <file> [bytes=256]\n")
            return 0
        limit = 256
        if len(args) >= 2 and args[1].isdigit():
            limit = int(args[1])
        p = ctx.resolve_path(args[0])
        if not p.is_file():
            ctx.out(f"[hexdump] not a file: {p}\n")
            return 1
        try:
            with open(p, "rb") as f:
                data = f.read(limit)
            for i in range(0, len(data), 16):
                chunk = data[i:i + 16]
                hexpart = " ".join(f"{b:02x}" for b in chunk)
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                ctx.out(f"{i:08x}  {hexpart:<48}  {asc}\n")
            if p.stat().st_size > limit:
                ctx.out(f"... ({p.stat().st_size - limit} more bytes)\n")
            return 0
        except Exception as e:
            ctx.out(f"[hexdump] {e}\n")
            return 1

    def cmd_strings(args, ctx):
        if not args:
            ctx.out("usage: strings <file> [min=4]\n")
            return 0
        min_len = 4
        if len(args) >= 2 and args[1].isdigit():
            min_len = int(args[1])
        p = ctx.resolve_path(args[0])
        if not p.is_file():
            ctx.out(f"[strings] not a file: {p}\n")
            return 1
        try:
            with open(p, "rb") as f:
                data = f.read(4 * 1024 * 1024)
            current = []
            count = 0
            for b in data:
                if 32 <= b < 127:
                    current.append(chr(b))
                else:
                    if len(current) >= min_len:
                        ctx.out("".join(current) + "\n")
                        count += 1
                        if count >= 2000:
                            ctx.out("... (truncated)\n")
                            return 0
                    current = []
            if len(current) >= min_len:
                ctx.out("".join(current) + "\n")
            return 0
        except Exception as e:
            ctx.out(f"[strings] {e}\n")
            return 1

    def cmd_file(args, ctx):
        if not args:
            ctx.out("usage: file <path>\n")
            return 0
        p = ctx.resolve_path(args[0])
        if not p.exists():
            ctx.out(f"[file] not found: {p}\n")
            return 1
        if p.is_dir():
            ctx.out(f"{p}: directory\n")
            return 0
        try:
            with open(p, "rb") as f:
                head = f.read(32)
        except Exception as e:
            ctx.out(f"[file] {e}\n")
            return 1
        for magic, desc in _MAGIC:
            if head.startswith(magic):
                ctx.out(f"{p}: {desc}\n")
                return 0
        printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
        if head and printable / len(head) > 0.9:
            ctx.out(f"{p}: ASCII text\n")
        else:
            ctx.out(f"{p}: data\n")
        return 0

    def cmd_tree(args, ctx):
        root = ctx.resolve_path(args[0]) if args else ctx.cwd
        max_depth = 3
        if len(args) >= 2 and args[1].isdigit():
            max_depth = int(args[1])
        if not root.is_dir():
            ctx.out(f"[tree] not a directory: {root}\n")
            return 1
        ctx.out(f"{root}\n")

        def walk(d, prefix="", depth=0):
            if depth >= max_depth:
                return
            try:
                entries = sorted(d.iterdir(),
                                 key=lambda p: (not p.is_dir(), p.name.lower()))
            except PermissionError:
                return
            for i, e in enumerate(entries):
                last = i == len(entries) - 1
                branch = "`-- " if last else "|-- "
                ctx.out(prefix + branch + e.name + "\n")
                if e.is_dir():
                    walk(e, prefix + ("    " if last else "|   "), depth + 1)

        walk(root)
        return 0

    # -- file ops --------------------------------------------------------
    def cmd_mkdir(args, ctx):
        if not args:
            ctx.out("usage: mkdir <path>\n")
            return 0
        p = ctx.resolve_path(args[0])
        try:
            p.mkdir(parents=True, exist_ok=True)
            ctx.out(f"[mkdir] created {p}\n")
            return 0
        except Exception as e:
            ctx.out(f"[mkdir] {e}\n")
            return 1

    def cmd_touch(args, ctx):
        if not args:
            ctx.out("usage: touch <file>\n")
            return 0
        p = ctx.resolve_path(args[0])
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.touch()
            ctx.out(f"[touch] {p}\n")
            return 0
        except Exception as e:
            ctx.out(f"[touch] {e}\n")
            return 1

    def cmd_cp(args, ctx):
        if len(args) < 2:
            ctx.out("usage: cp <src> <dst>\n")
            return 0
        src = ctx.resolve_path(args[0])
        dst = ctx.resolve_path(args[1])
        try:
            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                shutil.copy2(src, dst)
            ctx.out(f"[cp] {src} -> {dst}\n")
            return 0
        except Exception as e:
            ctx.out(f"[cp] {e}\n")
            return 1

    def cmd_mv(args, ctx):
        if len(args) < 2:
            ctx.out("usage: mv <src> <dst>\n")
            return 0
        src = ctx.resolve_path(args[0])
        dst = ctx.resolve_path(args[1])
        try:
            shutil.move(str(src), str(dst))
            ctx.out(f"[mv] {src} -> {dst}\n")
            return 0
        except Exception as e:
            ctx.out(f"[mv] {e}\n")
            return 1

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
        for t in targets:
            target = ctx.resolve_path(t)
            try:
                if target.is_dir():
                    if not recursive:
                        ctx.out(f"[rm] {target} is a directory (use -r)\n")
                        rc = 1
                        continue
                    shutil.rmtree(target)
                else:
                    target.unlink()
                ctx.out(f"[rm] removed {target}\n")
            except Exception as e:
                ctx.out(f"[rm] failed {target}: {e}\n")
                rc = 1
        return rc

    # -- system ----------------------------------------------------------
    def cmd_env(args, ctx):
        for k in sorted(os.environ):
            ctx.out(f"{k}={os.environ[k]}\n")
        return 0

    def cmd_date(args, ctx):
        ctx.out(datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n")
        return 0

    def cmd_whoami(args, ctx):
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USER") or os.environ.get("USERNAME") or "?"
        ctx.out(f"{user}\n")
        return 0

    def cmd_history(args, ctx):
        for i, c in enumerate(ctx.history, 1):
            ctx.out(f"{i:>4}  {c}\n")
        return 0

    def cmd_which(args, ctx):
        if not args:
            ctx.out("usage: which <command>\n")
            return 0
        name = args[0]
        if ctx.has_command(name):
            ctx.out(f"{name}: built-in command\n")
            return 0
        found = shutil.which(name)
        if found:
            ctx.out(f"{found}\n")
            return 0
        ctx.out(f"[which] {name} not found\n")
        return 1

    def cmd_sleep(args, ctx):
        try:
            secs = float(args[0]) if args else 1.0
        except ValueError:
            ctx.out("usage: sleep <seconds>\n")
            return 0
        time.sleep(max(0.0, min(secs, 60.0)))
        return 0

    def cmd_open(args, ctx):
        p = ctx.resolve_path(args[0]) if args else ctx.cwd
        try:
            if os.name == "nt":
                os.startfile(str(p))
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(p)])
            else:
                subprocess.Popen(["xdg-open", str(p)])
            ctx.out(f"[open] {p}\n")
            return 0
        except Exception as e:
            ctx.out(f"[open] {e}\n")
            return 1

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
                             key=lambda p: (not p.is_dir(), p.name.lower()))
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

    # ------------------------------------------------------------------
    # Register everything
    # ------------------------------------------------------------------
    terminal.register_command("cd", cmd_cd, "cd <path>                       change directory")
    terminal.register_command("pwd", cmd_pwd, "pwd                             show working directory")
    terminal.register_command("clear", cmd_clear, "clear, cls                      clear the screen")
    terminal.register_command("cls", cmd_clear, "clear, cls                      clear the screen")
    terminal.register_command("help", cmd_help, "help [command]                  show help")
    terminal.register_command("exit", cmd_exit, "exit                            no-op")

    terminal.register_command("cat", cmd_cat, "cat <file>                      print a text file")
    terminal.register_command("head", cmd_head, "head <file> [n=10]              first n lines")
    terminal.register_command("tail", cmd_tail, "tail <file> [n=10]              last n lines")
    terminal.register_command("wc", cmd_wc, "wc <file>                       line/word/char count")
    terminal.register_command("echo", cmd_echo, "echo <text>                     print text")
    terminal.register_command("grep", cmd_grep, "grep [-i] <pat> <file|dir>      search text")
    terminal.register_command("find", cmd_find, "find <pattern> [path]           find files by name")
    terminal.register_command("hash", cmd_hash, "hash <file> [algo=sha256]       file hash")
    terminal.register_command("hexdump", cmd_hexdump, "hexdump <file> [bytes=256]      hex view")
    terminal.register_command("strings", cmd_strings, "strings <file> [min=4]          printable strings")
    terminal.register_command("file", cmd_file, "file <path>                     file type detection")
    terminal.register_command("tree", cmd_tree, "tree [path] [depth=3]           directory tree")

    terminal.register_command("mkdir", cmd_mkdir, "mkdir <path>                    create a directory")
    terminal.register_command("touch", cmd_touch, "touch <file>                    create empty file")
    terminal.register_command("cp", cmd_cp, "cp <src> <dst>                  copy")
    terminal.register_command("mv", cmd_mv, "mv <src> <dst>                  move or rename")
    terminal.register_command("rm", cmd_rm, "rm [-r] <path>                  remove a file or directory")

    terminal.register_command("env", cmd_env, "env                             environment vars")
    terminal.register_command("date", cmd_date, "date                            current date/time")
    terminal.register_command("whoami", cmd_whoami, "whoami                          current user")
    terminal.register_command("history", cmd_history, "history                         command history")
    terminal.register_command("which", cmd_which, "which <command>                 locate a command")
    terminal.register_command("sleep", cmd_sleep, "sleep <seconds>                 sleep")
    terminal.register_command("open", cmd_open, "open [path]                     open in OS file manager")
    terminal.register_command("ls", cmd_ls, "ls [path]                       list a directory")


# ===========================================================================
# Lauren-specific commands
# ===========================================================================
def register_lauren_commands(terminal, lauren):
    """Register commands that need the Lauren app instance."""

    # ----- decomp -----------------------------------------------------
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
                mode = args[i + 1]; i += 2
            elif args[i] == "--backend" and i + 1 < len(args):
                backend = args[i + 1]; i += 2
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

        lauren.decompiler = d
        lauren._stream_all = d.instructions
        return 0

    terminal.register_command(
        "decomp", cmd_decomp,
        "decomp <file> [--mode x64|x86|z80] [--backend capstone|table|both]")

    # ----- edit -------------------------------------------------------
    def cmd_edit(args, ctx):
        if not args:
            ctx.out("usage: edit <file>\n")
            return 0
        path = ctx.resolve_path(args[0])
        if not path.is_file():
            ctx.out(f"[edit] not a file: {path}\n")
            return 1
        lauren.after(0, lambda: lauren.open_decomp_in_code(path))
        ctx.out(f"[edit] opened {path}\n")
        return 0

    terminal.register_command("edit", cmd_edit,
                              "edit <file>                     open in code editor")

    # ----- binary -----------------------------------------------------
    def cmd_binary(args, ctx):
        if not args:
            ctx.out("usage: binary <file>\n")
            return 0
        path = ctx.resolve_path(args[0])
        if not path.is_file():
            ctx.out(f"[binary] not a file: {path}\n")
            return 1
        lauren.after(0, lambda: lauren.open_universal_binary(path))
        ctx.out(f"[binary] opened {path}\n")
        return 0

    terminal.register_command("binary", cmd_binary,
                              "binary <file>                   open in hex viewer")

    # ----- explorer ---------------------------------------------------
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

    terminal.register_command("explorer", cmd_explorer,
                              "explorer [path]                 open in OS file manager")

    # ----- search -----------------------------------------------------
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

    terminal.register_command("search", cmd_search,
                              "search <pattern> [path]         file search")

    # ----- osint ------------------------------------------------------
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
                o = lauren._get_osint()
                if flag == "-d":
                    g = Graph()
                    o.pivot_domain(target, g)
                    o.pivot_expand(g, max_rounds=1)
                    ctx.out(f"[osint] domain recon: {len(g)} nodes\n")
                    lauren.after(0, lambda: lauren._osint_done(target, g))
                elif flag == "-i":
                    g = Graph()
                    o.pivot_ip(target, g)
                    ctx.out(f"[osint] ip recon: {len(g)} nodes\n")
                    lauren.after(0, lambda: lauren._osint_done(target, g))
                elif flag == "-u":
                    if lauren.username_checker is None:
                        lauren.username_checker = UsernameChecker(
                            log_callback=lauren._username_log,
                            proxy=lauren._hopper_proxy())
                    hits = lauren.username_checker.check(target)
                    for h in hits:
                        ctx.out(f"  {h['site']:<20}  {h['url']}\n")
                    ctx.out(f"[osint] {len(hits)} hits for '{target}'\n")
                elif flag == "-e":
                    g = Graph()
                    o.pivot_email(target, g)
                    for node in g.nodes.values():
                        ctx.out(f"[{node.type}] {node.label}\n")
                        for k, v in node.properties.items():
                            if k == "_pivoted":
                                continue
                            ctx.out(f"    {k}: {v}\n")
                elif flag == "-p":
                    meta = o.lookup_phone(target)
                    for k, v in meta.items():
                        ctx.out(f"  {k:<12}  {v}\n")
                elif flag == "-img":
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

    terminal.register_command("osint", cmd_osint,
                              "osint <-u|-e|-d|-i|-p|-img> <target>")

    # ----- username ---------------------------------------------------
    def cmd_username(args, ctx):
        if not args:
            ctx.out("usage: username <name>\n")
            return 0
        name = args[0]
        if lauren.username_checker is None:
            lauren.username_checker = UsernameChecker(
                log_callback=lauren._username_log,
                proxy=lauren._hopper_proxy())

        def worker():
            try:
                hits = lauren.username_checker.check(name)
                for h in hits:
                    ctx.out(f"  {h['site']:<20}  {h['url']}\n")
                ctx.out(f"[username] {len(hits)} hits for '{name}'\n")
            except Exception:
                ctx.out(traceback.format_exc())

        threading.Thread(target=worker, daemon=True).start()
        ctx.out(f"[username] checking '{name}'...\n")
        return 0

    terminal.register_command("username", cmd_username,
                              "username <name>                 enumerate public profiles")

    # ----- hop --------------------------------------------------------
    def cmd_hop(args, ctx):
        if not args or args[0] in ("-h", "--help"):
            ctx.out("usage: hop start|stop|status\n")
            return 0
        sub = args[0].lower()
        if sub == "start":
            lauren.after(0, lauren.start_iphopper)
            ctx.out("[hop] starting...\n")
        elif sub == "stop":
            lauren.after(0, lauren.stop_iphopper)
            ctx.out("[hop] stopping...\n")
        elif sub == "status":
            running = lauren.hopper is not None and lauren.hopper.is_running()
            ip = lauren.hopper.current_ip if running else None
            ctx.out(f"[hop] running={running} ip={ip}\n")
        else:
            ctx.out(f"[hop] unknown: {sub}\n")
            return 1
        return 0

    terminal.register_command("hop", cmd_hop, "hop start|stop|status")

    # ----- graph ------------------------------------------------------
    def cmd_graph(args, ctx):
        g = lauren.osint_last_graph
        if g is None:
            ctx.out("[graph] no graph yet; run an osint command first\n")
            return 1
        ctx.out(f"nodes: {len(g.nodes)}   edges: {len(g.edges)}\n")
        for node in sorted(g.nodes.values(), key=lambda n: (n.type, n.label)):
            ctx.out(f"[{node.type}] {node.label}\n")
        return 0

    terminal.register_command("graph", cmd_graph,
                              "graph                           show last osint graph")

    # ----- saveasm ----------------------------------------------------
    def cmd_saveasm(args, ctx):
        if not args:
            ctx.out("usage: saveasm <file>\n")
            return 0
        target = ctx.resolve_path(args[0])
        try:
            content = lauren.decomp_content.get(1.0, "end-1c")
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

    terminal.register_command("saveasm", cmd_saveasm,
                              "saveasm <file>                  save decompiler pane")

    # ----- tabs -------------------------------------------------------
    def cmd_tabs(args, ctx):
        for tid in lauren.right.tabs():
            label = lauren.right.tab(tid, "text")
            marker = " *" if tid == lauren.right.select() else ""
            ctx.out(f"  {label}{marker}\n")
        return 0

    terminal.register_command("tabs", cmd_tabs,
                              "tabs                            list notebook tabs")

    # ----- wipe -------------------------------------------------------
    def cmd_wipe(args, ctx):
        ctx.out("\x0c")
        if args and args[0] in ("-h", "--all"):
            lauren._term_history = []
            lauren._term_history_idx = 0
        return 0

    terminal.register_command("wipe", cmd_wipe,
                              "wipe [-h]                       clear the pane")

    # ----- kb ---------------------------------------------------------
    def cmd_kb(args, ctx):
        kb = KnowledgeBase()

        if not args:
            ctx.out(DISCLAIMER)
            ctx.out("Kernel vulnerability knowledge base.\n\n")
            ctx.out("usage:\n")
            ctx.out("  kb <class>       show one class\n")
            ctx.out("  kb list          list all classes\n")
            ctx.out("  kb search <t>    search\n")
            ctx.out("  kb all           everything\n\n")
            ctx.out("Classes:\n")
            for k in kb.keys():
                entry = kb.get(k)
                ctx.out(f"  {k:<20}  {entry['name']}\n")
            return 0

        sub = args[0].lower()
        if sub == "list":
            for k in kb.keys():
                entry = kb.get(k)
                ctx.out(f"  {k:<20}  {entry['name']}\n")
            return 0
        if sub == "all":
            ctx.out(kb.format_all())
            return 0
        if sub == "search":
            if len(args) < 2:
                ctx.out("usage: kb search <term>\n")
                return 1
            hits = kb.search(args[1])
            for h in hits:
                entry = kb.get(h)
                ctx.out(f"  {h:<20}  {entry['name']}\n")
            return 0
        ctx.out(kb.format(sub))
        return 0

    terminal.register_command("kb", cmd_kb,
                              "kb <class>                      kernel vuln knowledge base")


# ===========================================================================
# Fuzzer commands
# ===========================================================================
def register_fuzzer_commands(terminal, lauren):
    """Register the fuzzer commands."""

    # ----- fuzz (driver + file) ---------------------------------------
    def cmd_fuzz(args, ctx):
        if not args or args[0] in ("-h", "--help"):
            ctx.out("usage:\n")
            ctx.out("  fuzz <driver>                        fuzz a driver's IOCTLs\n")
            ctx.out("  fuzz --file <target> [--seed <dir>]  fuzz a file parser\n")
            ctx.out("options:\n")
            ctx.out("  --ioctl START END   hex range "
                    "(default 0x00220000..0x00222000)\n")
            ctx.out("  --rate N            max attempts/sec (default 500)\n")
            ctx.out("  --max N             stop after N attempts\n")
            ctx.out("  --phase P           normal|boundary|mutation|length|"
                    "pointer|mixed|concurrent|all\n")
            return 0

        if args[0] == "--file":
            if len(args) < 2:
                ctx.out("[fuzz] --file requires a target\n")
                return 1
            target = ctx.resolve_path(args[1])
            seed_dir = None
            rate = 500
            max_attempts = None
            i = 2
            while i < len(args):
                if args[i] == "--seed" and i + 1 < len(args):
                    seed_dir = ctx.resolve_path(args[i + 1]); i += 2
                elif args[i] == "--rate" and i + 1 < len(args):
                    rate = int(args[i + 1]); i += 2
                elif args[i] == "--max" and i + 1 < len(args):
                    max_attempts = int(args[i + 1]); i += 2
                else:
                    i += 1

            ctx.out(f"[fuzz] file mode: {target}\n")
            if seed_dir:
                ctx.out(f"[fuzz] seed dir:  {seed_dir}\n")
            ctx.out(f"[fuzz] rate:      {rate}/sec\n")
            ctx.out("[fuzz] running... (Ctrl+C in the input line to stop)\n")

            ff = FileFuzzer(target, seed_dir=seed_dir,
                            log_callback=lambda lvl, msg: ctx.out(
                                f"[fuzz/{lvl}] {msg}\n"))
            lauren._active_fuzzer = ff

            def worker_file():
                try:
                    stats = ff.run(max_attempts=max_attempts, rate_limit=rate)
                    ctx.out(f"\n[fuzz] {stats['crashes']} crashes "
                            f"from {stats['attempts']} attempts\n")
                except Exception:
                    ctx.out(traceback.format_exc())
                finally:
                    lauren._active_fuzzer = None

            threading.Thread(target=worker_file, daemon=True).start()
            return 0

        # Driver mode
        driver = args[0]
        ioctl_start, ioctl_end = 0x00220000, 0x00222000
        rate = 500
        max_attempts = None
        phase = "all"

        i = 1
        while i < len(args):
            a = args[i]
            if a == "--ioctl" and i + 2 < len(args):
                ioctl_start = int(args[i + 1], 0)
                ioctl_end = int(args[i + 2], 0)
                i += 3
            elif a == "--rate" and i + 1 < len(args):
                rate = int(args[i + 1]); i += 2
            elif a == "--max" and i + 1 < len(args):
                max_attempts = int(args[i + 1]); i += 2
            elif a == "--phase" and i + 1 < len(args):
                phase = args[i + 1]; i += 2
            else:
                i += 1

        ctx.out(f"[fuzz] target:      {driver}\n")
        ctx.out(f"[fuzz] ioctl range: {ioctl_start:#010x}..{ioctl_end:#010x}\n")
        ctx.out(f"[fuzz] rate:        {rate}/sec\n")
        ctx.out(f"[fuzz] phase:       {phase}\n")
        ctx.out("[fuzz] ensure Driver Verifier is enabled on the target\n\n")

        strategies = IoctlStrategies()
        before_names = {f.name for f in crash_mod.list_minidumps()}

        def worker():
            try:
                h = Harness(driver,
                            log_callback=lambda lvl, msg: ctx.out(
                                f"[fuzz/{lvl}] {msg}\n"))
                lauren._active_fuzzer = h
                crashes = []
                phases_run = []
                codes_capped = list(range(ioctl_start, ioctl_end, 4))[:0x200]

                def check_dumps():
                    for d in crash_mod.collect_new_minidumps(before_names):
                        info = crash_mod.read_minidump_bugcheck(d)
                        if info:
                            crashes.append({
                                "bugcheck_code": info["code"],
                                "minidump": str(d),
                            })

                def run_phase(name, strategy):
                    if h.stopped():
                        return
                    ctx.out(f"[fuzz] phase: {name}\n")
                    h.run(strategy, rate_limit=rate, max_attempts=max_attempts)
                    phases_run.append(name)
                    check_dumps()

                if phase in ("all", "normal"):
                    run_phase("normal", strategies.normal_ioctls(
                        ioctl_start, ioctl_end))
                if phase in ("all", "boundary"):
                    run_phase("boundary", strategies.boundary_sizes(
                        ioctl_start, ioctl_end))
                if phase in ("all", "mutation"):
                    run_phase("mutation", strategies.mutation_rounds(
                        codes_capped, rounds=200))
                if phase in ("all", "length"):
                    run_phase("length", strategies.structured_length_field(
                        codes_capped))
                if phase in ("all", "pointer"):
                    run_phase("pointer", strategies.pointer_field_probe(
                        codes_capped))
                if phase in ("all", "mixed"):
                    run_phase("mixed", strategies.mixed_integer_struct(
                        codes_capped))
                if phase in ("all", "concurrent"):
                    run_phase("concurrent", strategies.concurrent(
                        codes_capped, per_code=4))

                check_dumps()

                report_text = report_mod.build_report(
                    driver, h.stats, crashes,
                    [c["minidump"] for c in crashes],
                    phases=phases_run)
                ctx.out("\n" + report_text + "\n")

                report_dir = Path("_fuzz_reports")
                report_dir.mkdir(exist_ok=True)
                ts = int(time.time())
                report_path = report_dir / f"{driver}_{ts}.txt"
                report_path.write_text(report_text, encoding="utf-8")
                ctx.out(f"[fuzz] report saved: {report_path}\n")
            except Exception:
                ctx.out(traceback.format_exc())
            finally:
                lauren._active_fuzzer = None

        threading.Thread(target=worker, daemon=True).start()
        return 0

    terminal.register_command(
        "fuzz", cmd_fuzz,
        "fuzz <driver> | fuzz --file <target>   fuzz driver or file parser")

    # ----- fuzz-kernel ------------------------------------------------
    def cmd_fuzz_kernel(args, ctx):
        if not args or args[0] in ("-h", "--help"):
            ctx.out("usage: fuzz-kernel [options]\n")
            ctx.out("  --pattern REGEX   only syscalls matching (default all)\n")
            ctx.out("  --rate N          attempts/sec (default 200)\n")
            ctx.out("  --max N           stop after N attempts\n")
            ctx.out("  --iters N         attempts per syscall (default 64)\n")
            ctx.out("  --zw              include Zw* aliases\n")
            ctx.out("  --fresh           ignore previous resume state\n")
            ctx.out("\nCalls Nt* functions exported by ntdll with generated\n")
            ctx.out("arguments. Progress is written to _fuzz_state.jsonl so\n")
            ctx.out("the next run resumes if the kernel bugchecks.\n")
            return 0

        pattern = None
        rate = 200
        max_attempts = None
        iters = 64
        include_zw = False
        fresh = False

        i = 0
        while i < len(args):
            a = args[i]
            if a == "--pattern" and i + 1 < len(args):
                pattern = args[i + 1]; i += 2
            elif a == "--rate" and i + 1 < len(args):
                rate = int(args[i + 1]); i += 2
            elif a == "--max" and i + 1 < len(args):
                max_attempts = int(args[i + 1]); i += 2
            elif a == "--iters" and i + 1 < len(args):
                iters = int(args[i + 1]); i += 2
            elif a == "--zw":
                include_zw = True; i += 1
            elif a == "--fresh":
                fresh = True; i += 1
            else:
                i += 1

        if fresh:
            try:
                Path("_fuzz_resume.json").unlink(missing_ok=True)
            except Exception:
                pass

        ctx.out(f"[kfuzz] pattern: {pattern or '(all Nt*)'}\n")
        ctx.out(f"[kfuzz] rate:    {rate}/sec\n")
        ctx.out(f"[kfuzz] iters:   {iters} per syscall\n")
        ctx.out("[kfuzz] running... (Ctrl+C to stop; a bugcheck kills the VM)\n")

        kf = kernelfuzz.KernelFuzzer(
            log_callback=lambda lvl, msg: ctx.out(f"[kfuzz/{lvl}] {msg}\n"))
        lauren._active_fuzzer = kf

        def worker():
            try:
                stats = kf.run(pattern=pattern,
                               max_attempts=max_attempts,
                               rate_limit=rate,
                               per_syscall_iters=iters,
                               include_zw=include_zw)
                ctx.out("\n" + "=" * 72 + "\n")
                ctx.out("Kernel syscall fuzz summary\n")
                ctx.out("=" * 72 + "\n")
                ctx.out(f"  attempts:             {stats['attempts']}\n")
                ctx.out(f"  success:              {stats['success']}\n")
                ctx.out(f"  expected errors:      {stats['expected_error']}\n")
                ctx.out(f"  unusual NTSTATUS:     {stats['unexpected_status']}\n")
                ctx.out(f"  userland exceptions:  {stats['userland_exceptions']}\n")
                ctx.out(f"  elapsed:              {stats['elapsed']:.1f}s\n")
                if stats["unexpected_samples"]:
                    ctx.out("\nUnusual results:\n")
                    for s in stats["unexpected_samples"][:20]:
                        ctx.out(f"  {s['syscall']:<40}  {s['reason']}\n")
            except Exception:
                ctx.out(traceback.format_exc())
            finally:
                lauren._active_fuzzer = None

        threading.Thread(target=worker, daemon=True).start()
        return 0

    terminal.register_command(
        "fuzz-kernel", cmd_fuzz_kernel,
        "fuzz-kernel [options]           fuzz the kernel syscall surface")
