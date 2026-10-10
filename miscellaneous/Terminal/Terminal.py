"""
miscellaneous/Terminal/terminal.py

Integrated shell engine for Lauren.

Responsibilities:
    * Run commands in a background thread so the GUI stays responsive.
    * Stream output through a callback.
    * Dispatch each command to a registered handler, or to the platform
      shell if no handler matches.
    * Own the working directory and path resolution.

The engine knows nothing about specific commands. All commands live in
commands.py and are registered on the Terminal at construction time.
Any module can register more by calling
terminal.register_command(name, handler, help_line).

Handler signature:
    handler(args_list, ctx) -> int exit code
where ctx is the Terminal instance. Write output via ctx.out(text).
"""

import os
import shlex
import signal
import subprocess
import threading
import time
from pathlib import Path


_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_CREATE_NEW_PROCESS_GROUP = 0x00000200 if os.name == "nt" else 0


class Terminal:
    def __init__(self, cwd=None, log_callback=None, output_callback=None):
        self.cwd = Path(cwd) if cwd else Path.home()
        self._external_log = log_callback
        self._external_output = output_callback
        self.log = self._dispatch_log

        self._custom = {}       # name -> (handler, help_line)
        self._history = []      # commands executed this session
        self._max_history = 500

        self._proc = None
        self._thread = None
        self._lock = threading.Lock()
        self._running = False
        self._active_cmd = None

        # Register the built-in command set. Imported here rather than
        # at module level so commands.py can import Terminal if needed
        # without a circular import.
        from . import commands
        commands.register_builtins(self)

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
        """Write text to the terminal pane. Called by handlers."""
        if self._external_output is None:
            return
        try:
            self._external_output(text)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Command registration
    # ------------------------------------------------------------------
    def register_command(self, name, handler, help_line=""):
        self._custom[name.lower()] = (handler, help_line)

    def unregister_command(self, name):
        self._custom.pop(name.lower(), None)

    def list_commands(self):
        return sorted(self._custom.items())

    def has_command(self, name):
        return name.lower() in self._custom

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

    @property
    def history(self):
        return list(self._history)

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

        if not self._history or self._history[-1] != cmd:
            self._history.append(cmd)
            if len(self._history) > self._max_history:
                self._history = self._history[-self._max_history:]

        return self._dispatch(cmd)

    def _dispatch(self, cmd):
        try:
            tokens = shlex.split(cmd, posix=(os.name != "nt"))
        except ValueError as e:
            self.out(f"[terminal error] bad quoting: {e}\n")
            return 1
        if not tokens:
            return 0

        name = tokens[0].lower()
        entry = self._custom.get(name)
        if entry is not None:
            handler, _help = entry
            args = tokens[1:]
            try:
                rc = handler(args, self)
                return int(rc) if rc is not None else 0
            except Exception as e:
                self.out(f"[{name}] error: {e}\n")
                return 1

        return self._run_shell(cmd)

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
    # Directory / path helpers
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
            return False
        if not new.exists() or not new.is_dir():
            self.out(f"[terminal] not a directory: {new}\n")
            return False
        self.cwd = new
        return True

    def resolve_path(self, p):
        if p is None:
            return self.cwd
        path = Path(p.strip().strip('"').strip("'"))
        if not path.is_absolute():
            path = self.cwd / path
        return path
