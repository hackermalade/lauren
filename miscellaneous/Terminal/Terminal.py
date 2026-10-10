"""
Terminal - integrated shell for Lauren.

Runs commands in a background thread so the GUI stays responsive.
Streams stdout and stderr line by line to a callback.

Command resolution order:
  1. Built-ins (file ops, text tools, system info)
  2. Registered custom commands (decomp, osint, hop, ...)
  3. Fallback to the platform shell

Custom command handlers are callables:
    handler(args_list, ctx) -> int exit code
where `ctx` is the Terminal instance. Handlers write output by calling
ctx.out(text).
"""

import os
import getpass
import hashlib
import shlex
import shutil
import signal
import socket
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path


_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_CREATE_NEW_PROCESS_GROUP = 0x00000200 if os.name == "nt" else 0


# Very small magic-byte table for the `file` built-in. Not exhaustive.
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


class Terminal:
    def __init__(self, cwd=None, log_callback=None, output_callback=None):
        self.cwd = Path(cwd) if cwd else Path.home()
        self._external_log = log_callback
        self._external_output = output_callback
        self.log = self._dispatch_log

        self._custom = {}       # name -> (handler, help_line)
        self._history = []      # every command executed this session
        self._max_history = 500

        self._proc = None
        self._thread = None
        self._lock = threading.Lock()
        self._running = False
        self._active_cmd = None

    # ------------------------------------------------------------------
    # Output plumbing
    # ------------------------------------------------------------------
    def _dispatch_log(self, level, message):
        if self._external_log is None:
            return
        try:
            self._external_log(level, message)
        except Exception:
            pass

    def out(self, text):
        if self._external_output is None:
            return
        try:
            self._external_output(text)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Custom command registration
    # ------------------------------------------------------------------
    def register_command(self, name, handler, help_line=""):
        self._custom[name.lower()] = (handler, help_line)

    def unregister_command(self, name):
        self._custom.pop(name.lower(), None)

    def list_commands(self):
        return sorted(self._custom.items())

    # ------------------------------------------------------------------
    # Run state
    # ------------------------------------------------------------------
    def is_running(self):
        with self._lock:
            return self._running

    @property
    def working_dir(self):
        return self.cwd

    @property
    def active_command(self):
        with self._lock:
            return self._active_cmd

    # ------------------------------------------------------------------
    # Execute
    # ------------------------------------------------------------------
    def execute(self, command, on_output=None, on_complete=None):
        with self._lock:
            if self._running:
                self.out("[terminal] a command is already running\n")
                return
            self._running = True
            self._active_cmd = command

        if on_output is not None:
            self._external_output = on_output

        def worker():
            exit_code = -1
            try:
                exit_code = self._run_sync(command)
            except Exception as e:
                self.out(f"[terminal error] {e}\n")
            finally:
                with self._lock:
                    self._running = False
                    self._proc = None
                    self._active_cmd = None
                if on_complete:
                    try:
                        on_complete(exit_code)
                    except Exception:
                        pass

        self._thread = threading.Thread(
            target=worker, name="Terminal", daemon=True)
        self._thread.start()

    def _run_sync(self, command):
        cmd = command.strip()
        if not cmd:
            return 0

        # Track history
        if not self._history or self._history[-1] != cmd:
            self._history.append(cmd)
            if len(self._history) > self._max_history:
                self._history = self._history[-self._max_history:]

        rc = self._handle_builtin(cmd)
        if rc is not None:
            return rc

        rc = self._handle_custom(cmd)
        if rc is not None:
            return rc

        return self._run_shell(cmd)

    # ------------------------------------------------------------------
    # Built-in dispatch
    # ------------------------------------------------------------------
    def _handle_builtin(self, cmd):
        parts = cmd.split(None, 1)
        head = parts[0].lower() if parts else ""
        rest = parts[1] if len(parts) > 1 else ""

        # -- navigation ------------------------------------------------
        if head in ("clear", "cls"):
            self.out("\x0c")
            return 0
        if head == "cd":
            self.cd(rest if rest else str(Path.home()))
            self.out(f"[terminal] cwd is now {self.cwd}\n")
            return 0
        if head == "pwd":
            self.out(f"{self.cwd}\n")
            return 0
        if head == "exit":
            self.out("[terminal] exit\n")
            return 0
        if head == "help":
            self._print_help(rest)
            return 0

        # -- text / file inspection ------------------------------------
        if head == "cat":    return self._b_cat(rest)
        if head == "head":   return self._b_head(rest)
        if head == "tail":   return self._b_tail(rest)
        if head == "wc":     return self._b_wc(rest)
        if head == "echo":   return self._b_echo(rest)
        if head == "grep":   return self._b_grep(rest)
        if head == "find":   return self._b_find(rest)
        if head == "hash":   return self._b_hash(rest)
        if head == "hexdump":return self._b_hexdump(rest)
        if head == "strings":return self._b_strings(rest)
        if head == "file":   return self._b_file(rest)
        if head == "tree":   return self._b_tree(rest)

        # -- file ops --------------------------------------------------
        if head == "mkdir":  return self._b_mkdir(rest)
        if head == "touch":  return self._b_touch(rest)
        if head == "cp":     return self._b_cp(rest)
        if head == "mv":     return self._b_mv(rest)

        # -- system ----------------------------------------------------
        if head == "env":    return self._b_env()
        if head == "date":   return self._b_date()
        if head == "whoami": return self._b_whoami()
        if head == "history":return self._b_history()
        if head == "which":  return self._b_which(rest)
        if head == "sleep":  return self._b_sleep(rest)
        if head == "open":   return self._b_open(rest)

        return None

    # ------------------------------------------------------------------
    # Built-in implementations
    # ------------------------------------------------------------------
    def _b_cat(self, rest):
        p = self._one_arg(rest)
        if p is None:
            self.out("usage: cat <file>\n")
            return 0
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    self.out(line)
            return 0
        except Exception as e:
            self.out(f"[cat] {e}\n")
            return 1

    def _b_head(self, rest):
        args = rest.split()
        n = 10
        if len(args) >= 2 and args[1].isdigit():
            n = int(args[1])
        if not args:
            self.out("usage: head <file> [n]\n")
            return 0
        p = self.resolve_path(args[0])
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for i, line in enumerate(f):
                    if i >= n:
                        break
                    self.out(line)
            return 0
        except Exception as e:
            self.out(f"[head] {e}\n")
            return 1

    def _b_tail(self, rest):
        args = rest.split()
        n = 10
        if len(args) >= 2 and args[1].isdigit():
            n = int(args[1])
        if not args:
            self.out("usage: tail <file> [n]\n")
            return 0
        p = self.resolve_path(args[0])
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
            for line in lines[-n:]:
                self.out(line)
            return 0
        except Exception as e:
            self.out(f"[tail] {e}\n")
            return 1

    def _b_wc(self, rest):
        p = self._one_arg(rest)
        if p is None:
            self.out("usage: wc <file>\n")
            return 0
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                data = f.read()
            self.out(f"{len(data.splitlines()):>8} lines\n")
            self.out(f"{len(data.split()):>8} words\n")
            self.out(f"{len(data):>8} chars\n")
            return 0
        except Exception as e:
            self.out(f"[wc] {e}\n")
            return 1

    def _b_echo(self, rest):
        try:
            tokens = shlex.split(rest, posix=(os.name != "nt"))
        except ValueError:
            tokens = rest.split()
        self.out(" ".join(tokens) + "\n")
        return 0

    def _b_grep(self, rest):
        try:
            tokens = shlex.split(rest, posix=(os.name != "nt"))
        except ValueError as e:
            self.out(f"[grep] {e}\n")
            return 1
        if len(tokens) < 2:
            self.out("usage: grep [-i] <pattern> <file-or-dir>\n")
            return 0

        case_insensitive = False
        if tokens and tokens[0].lower() == "-i":
            case_insensitive = True
            tokens = tokens[1:]

        if len(tokens) < 2:
            self.out("usage: grep [-i] <pattern> <file-or-dir>\n")
            return 0

        pattern, target = tokens[0], tokens[1]
        root = self.resolve_path(target)

        import re as _re
        flags = _re.IGNORECASE if case_insensitive else 0
        try:
            rx = _re.compile(pattern, flags)
        except _re.error as e:
            self.out(f"[grep] bad pattern: {e}\n")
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
                            self.out(f"{f}:{i}: {line.rstrip()}\n")
                            hits += 1
                            if hits >= 200:
                                self.out("... (truncated)\n")
                                return 0
            except Exception:
                continue
        self.out(f"[grep] {hits} matches\n")
        return 0

    def _b_find(self, rest):
        try:
            tokens = shlex.split(rest, posix=(os.name != "nt"))
        except ValueError:
            tokens = rest.split()
        if not tokens:
            self.out("usage: find <pattern> [path]\n")
            return 0
        pattern = tokens[0]
        root = self.resolve_path(tokens[1]) if len(tokens) > 1 else self.cwd

        import fnmatch
        hits = 0
        for p in root.rglob("*"):
            if fnmatch.fnmatch(p.name, pattern):
                self.out(f"{p}\n")
                hits += 1
                if hits >= 500:
                    self.out("... (truncated)\n")
                    break
        self.out(f"[find] {hits} matches\n")
        return 0

    def _b_hash(self, rest):
        args = rest.split()
        algo = "sha256"
        if not args:
            self.out("usage: hash <file> [md5|sha1|sha256|sha512]\n")
            return 0
        if len(args) >= 2 and args[-1].lower() in ("md5", "sha1", "sha256", "sha512"):
            algo = args[-1].lower()
            args = args[:-1]
        p = self.resolve_path(args[0])
        if not p.is_file():
            self.out(f"[hash] not a file: {p}\n")
            return 1
        try:
            h = hashlib.new(algo)
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            self.out(f"{h.hexdigest()}  {p.name}\n")
            return 0
        except Exception as e:
            self.out(f"[hash] {e}\n")
            return 1

    def _b_hexdump(self, rest):
        args = rest.split()
        if not args:
            self.out("usage: hexdump <file> [bytes]\n")
            return 0
        limit = 256
        if len(args) >= 2 and args[1].isdigit():
            limit = int(args[1])
        p = self.resolve_path(args[0])
        if not p.is_file():
            self.out(f"[hexdump] not a file: {p}\n")
            return 1
        try:
            with open(p, "rb") as f:
                data = f.read(limit)
            for i in range(0, len(data), 16):
                chunk = data[i:i + 16]
                hexpart = " ".join(f"{b:02x}" for b in chunk)
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                self.out(f"{i:08x}  {hexpart:<48}  {asc}\n")
            if p.stat().st_size > limit:
                self.out(f"... ({p.stat().st_size - limit} more bytes)\n")
            return 0
        except Exception as e:
            self.out(f"[hexdump] {e}\n")
            return 1

    def _b_strings(self, rest):
        args = rest.split()
        if not args:
            self.out("usage: strings <file> [min_len=4]\n")
            return 0
        min_len = 4
        if len(args) >= 2 and args[1].isdigit():
            min_len = int(args[1])
        p = self.resolve_path(args[0])
        if not p.is_file():
            self.out(f"[strings] not a file: {p}\n")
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
                        self.out("".join(current) + "\n")
                        count += 1
                        if count >= 2000:
                            self.out("... (truncated)\n")
                            return 0
                    current = []
            if len(current) >= min_len:
                self.out("".join(current) + "\n")
            return 0
        except Exception as e:
            self.out(f"[strings] {e}\n")
            return 1

    def _b_file(self, rest):
        p = self._one_arg(rest)
        if p is None:
            self.out("usage: file <path>\n")
            return 0
        if not p.exists():
            self.out(f"[file] not found: {p}\n")
            return 1
        if p.is_dir():
            self.out(f"{p}: directory\n")
            return 0
        try:
            with open(p, "rb") as f:
                head = f.read(32)
        except Exception as e:
            self.out(f"[file] {e}\n")
            return 1
        for magic, desc in _MAGIC:
            if head.startswith(magic):
                self.out(f"{p}: {desc}\n")
                return 0
        self.out(f"{p}: data\n")
        return 0

    def _b_tree(self, rest):
        args = rest.split()
        root = self.resolve_path(args[0]) if args else self.cwd
        max_depth = 3
        if len(args) >= 2 and args[1].isdigit():
            max_depth = int(args[1])
        if not root.is_dir():
            self.out(f"[tree] not a directory: {root}\n")
            return 1
        self.out(f"{root}\n")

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
                self.out(prefix + branch + e.name + "\n")
                if e.is_dir():
                    walk(e, prefix + ("    " if last else "|   "), depth + 1)

        walk(root)
        return 0

    def _b_mkdir(self, rest):
        p = self._one_arg(rest)
        if p is None:
            self.out("usage: mkdir <path>\n")
            return 0
        try:
            p.mkdir(parents=True, exist_ok=True)
            self.out(f"[mkdir] created {p}\n")
            return 0
        except Exception as e:
            self.out(f"[mkdir] {e}\n")
            return 1

    def _b_touch(self, rest):
        p = self._one_arg(rest)
        if p is None:
            self.out("usage: touch <file>\n")
            return 0
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.touch()
            self.out(f"[touch] {p}\n")
            return 0
        except Exception as e:
            self.out(f"[touch] {e}\n")
            return 1

    def _b_cp(self, rest):
        args = rest.split()
        if len(args) < 2:
            self.out("usage: cp <src> <dst>\n")
            return 0
        src = self.resolve_path(args[0])
        dst = self.resolve_path(args[1])
        try:
            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                shutil.copy2(src, dst)
            self.out(f"[cp] {src} -> {dst}\n")
            return 0
        except Exception as e:
            self.out(f"[cp] {e}\n")
            return 1

    def _b_mv(self, rest):
        args = rest.split()
        if len(args) < 2:
            self.out("usage: mv <src> <dst>\n")
            return 0
        src = self.resolve_path(args[0])
        dst = self.resolve_path(args[1])
        try:
            shutil.move(str(src), str(dst))
            self.out(f"[mv] {src} -> {dst}\n")
            return 0
        except Exception as e:
            self.out(f"[mv] {e}\n")
            return 1

    def _b_env(self):
        for k in sorted(os.environ):
            self.out(f"{k}={os.environ[k]}\n")
        return 0

    def _b_date(self):
        self.out(datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n")
        return 0

    def _b_whoami(self):
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USER") or os.environ.get("USERNAME") or "?"
        self.out(f"{user}\n")
        return 0

    def _b_history(self):
        for i, cmd in enumerate(self._history, 1):
            self.out(f"{i:>4}  {cmd}\n")
        return 0

    def _b_which(self, rest):
        name = self._one_arg(rest)
        if name is None:
            self.out("usage: which <command>\n")
            return 0
        found = shutil.which(name)
        if found:
            self.out(f"{found}\n")
            return 0
        self.out(f"[which] {name} not found\n")
        return 1

    def _b_sleep(self, rest):
        arg = self._one_arg(rest)
        try:
            secs = float(arg) if arg else 1.0
        except ValueError:
            self.out("usage: sleep <seconds>\n")
            return 0
        time.sleep(max(0.0, min(secs, 60.0)))
        return 0

    def _b_open(self, rest):
        p = self._one_arg(rest)
        if p is None:
            p = self.cwd
        try:
            if os.name == "nt":
                os.startfile(str(p))
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(p)])
            else:
                subprocess.Popen(["xdg-open", str(p)])
            self.out(f"[open] {p}\n")
            return 0
        except Exception as e:
            self.out(f"[open] {e}\n")
            return 1

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _one_arg(self, rest):
        """Parse rest as a single path argument, or None."""
        try:
            tokens = shlex.split(rest, posix=(os.name != "nt"))
        except ValueError:
            tokens = rest.split()
        if not tokens:
            return None
        return self.resolve_path(tokens[0])

    # ------------------------------------------------------------------
    def _print_help(self, topic=""):
        topic = topic.strip().lower()
        entries = {
            "cd":      "cd <path>                       change directory",
            "pwd":     "pwd                             show working directory",
            "clear":   "clear | cls                     clear the screen",
            "help":    "help [command]                  show help",
            "exit":    "exit                            no-op",
            "cat":     "cat <file>                      print a text file",
            "head":    "head <file> [n=10]              first n lines",
            "tail":    "tail <file> [n=10]              last n lines",
            "wc":      "wc <file>                       line/word/char count",
            "echo":    "echo <text>                     print text",
            "grep":    "grep [-i] <pat> <file|dir>      search text",
            "find":    "find <pattern> [path]           find files by name",
            "hash":    "hash <file> [algo=sha256]       file hash",
            "hexdump": "hexdump <file> [bytes=256]      hex view",
            "strings": "strings <file> [min=4]          printable strings",
            "file":    "file <path>                     file type detection",
            "tree":    "tree [path] [depth=3]           directory tree",
            "mkdir":   "mkdir <path>                    create a directory",
            "touch":   "touch <file>                    create empty file",
            "cp":      "cp <src> <dst>                  copy",
            "mv":      "mv <src> <dst>                  move or rename",
            "env":     "env                             environment vars",
            "date":    "date                            current date/time",
            "whoami":  "whoami                          current user",
            "history": "history                         command history",
            "which":   "which <command>                 locate a command",
            "sleep":   "sleep <seconds>                 sleep",
            "open":    "open [path]                     open in OS file manager",
        }

        if topic and topic in entries:
            self.out(entries[topic] + "\n")
            return

        self.out("Built-in commands:\n")
        for name in sorted(entries):
            self.out(f"  {entries[name]}\n")

        if self._custom:
            self.out("\nCustom commands:\n")
            for name, (_h, line) in sorted(self._custom.items()):
                self.out(f"  {line}\n")

    # ------------------------------------------------------------------
    # Custom commands
    # ------------------------------------------------------------------
    def _handle_custom(self, cmd):
        try:
            tokens = shlex.split(cmd, posix=(os.name != "nt"))
        except ValueError as e:
            self.out(f"[terminal error] bad quoting: {e}\n")
            return 1
        if not tokens:
            return None

        name = tokens[0].lower()
        entry = self._custom.get(name)
        if entry is None:
            return None

        handler, _help = entry
        args = tokens[1:]
        try:
            rc = handler(args, self)
            if rc is None:
                rc = 0
            return int(rc)
        except Exception as e:
            self.out(f"[{name}] error: {e}\n")
            return 1

    # ------------------------------------------------------------------
    # Shell fallback
    # ------------------------------------------------------------------
    def _run_shell(self, cmd):
        kwargs = dict(
            shell=True,
            cwd=str(self.cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        if os.name == "nt":
            kwargs["creationflags"] = (_CREATE_NO_WINDOW
                                       | _CREATE_NEW_PROCESS_GROUP)
        else:
            kwargs["preexec_fn"] = os.setsid

        try:
            proc = subprocess.Popen(cmd, **kwargs)
        except Exception as e:
            self.out(f"[terminal error] {e}\n")
            return -1

        with self._lock:
            self._proc = proc

        try:
            for line in iter(proc.stdout.readline, ""):
                self.out(line)
        except Exception:
            pass
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass

        proc.wait()
        self.out(f"[terminal] exit {proc.returncode}\n")
        return proc.returncode

    # ------------------------------------------------------------------
    # Cancel
    # ------------------------------------------------------------------
    def cancel(self):
        with self._lock:
            proc = self._proc
        if proc is None or proc.poll() is not None:
            return False
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=_CREATE_NO_WINDOW,
                )
            else:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                deadline = time.time() + 2.0
                while time.time() < deadline:
                    if proc.poll() is not None:
                        return True
                    time.sleep(0.05)
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Directory
    # ------------------------------------------------------------------
    def cd(self, path):
        target = path.strip().strip('"').strip("'")
        if not target:
            target = str(Path.home())
        new = Path(target)
        if not new.is_absolute():
            new = self.cwd / new
        try:
            new = new.resolve()
        except OSError:
            self.out(f"[terminal] cannot resolve: {target}\n")
            return
        if not new.exists() or not new.is_dir():
            self.out(f"[terminal] not a directory: {new}\n")
            return
        self.cwd = new

    # ------------------------------------------------------------------
    def resolve_path(self, p):
        if p is None:
            return self.cwd
        path = Path(p.strip().strip('"').strip("'"))
        if not path.is_absolute():
            path = self.cwd / path
        return path
