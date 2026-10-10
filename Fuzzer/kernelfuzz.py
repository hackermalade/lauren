"""
Kernel syscall fuzzer.

Enumerates Nt*/Zw* functions from ntdll, calls each with generated
arguments, records crashes. Because a kernel bugcheck takes the whole
system down, every attempt is logged to disk before it's made; the
next run resumes from where the last one ended.

Workflow (single run):
    for each syscall in the target set:
        for each iteration:
            args = generator.generate(syscall.arg_count)
            write_line("_fuzz_state.jsonl", {"syscall": name, "args": args})
            try:
                result = syscall.call(*args)
            except OSError:
                # Userland-visible exception from the syscall. Logged.
                ...
            sleep(1 / rate)

If the kernel bugchecks, the state file has the last attempt. Next
run starts at the next syscall.
"""

import ctypes
import ctypes.wintypes as wt
import json
import os
import threading
import time
from pathlib import Path

from .syscalls import enumerate_syscalls, ArgGenerator, STATUS_SUCCESS


DEFAULT_STATE_FILE = "_fuzz_state.jsonl"
DEFAULT_RESUME_FILE = "_fuzz_resume.json"


class KernelFuzzer:
    def __init__(self, log_callback=None,
                 state_file=DEFAULT_STATE_FILE,
                 resume_file=DEFAULT_RESUME_FILE):
        self._external_log = log_callback or (lambda lvl, msg: None)
        self.state_file = Path(state_file)
        self.resume_file = Path(resume_file)

        self.gen = ArgGenerator()
        self._stop = threading.Event()

        self.stats = {
            "attempts": 0,
            "success": 0,
            "expected_error": 0,
            "unexpected_status": 0,
            "userland_exceptions": 0,
            "elapsed": 0.0,
            "last_syscall": None,
            "unexpected_samples": [],
        }
        self._max_samples = 40

    def _log(self, level, msg):
        try:
            self._external_log(level, msg)
        except Exception:
            pass

    def stop(self):
        self._stop.set()

    def stopped(self):
        return self._stop.is_set()

    # ------------------------------------------------------------------
    # State persistence
    # ------------------------------------------------------------------
    def _read_resume_index(self):
        if not self.resume_file.exists():
            return 0
        try:
            data = json.loads(self.resume_file.read_text())
            return int(data.get("next_index", 0))
        except Exception:
            return 0

    def _write_resume_index(self, index):
        try:
            self.resume_file.write_text(json.dumps({"next_index": index}))
        except Exception:
            pass

    def _log_attempt(self, syscall_name, args):
        """Append one line to the state file. Cheap. Called before
        each syscall so a crash leaves a record."""
        try:
            with open(self.state_file, "a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "t": time.time(),
                    "syscall": syscall_name,
                    "args": [int(a) & 0xFFFFFFFFFFFFFFFF for a in args],
                }) + "\n")
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Setup
    # ------------------------------------------------------------------
    def _populate_handle_pool(self):
        """Open a handful of handles so the fuzzer has something to pass
        as handle args. Each is a normal user-mode handle to a normal
        object."""
        k32 = ctypes.windll.kernel32

        # A file handle
        try:
            h = k32.CreateFileW(
                "C:\\Windows\\System32\\kernel32.dll",
                0x80000000, 1, None, 3, 0x80, None)
            if h not in (-1, 0, None):
                self.gen.add_handle(h)
        except Exception:
            pass

        # An event handle
        try:
            h = k32.CreateEventW(None, False, False, None)
            if h:
                self.gen.add_handle(h)
        except Exception:
            pass

        # A mutex handle
        try:
            h = k32.CreateMutexW(None, False, None)
            if h:
                self.gen.add_handle(h)
        except Exception:
            pass

        # A pipe handle
        try:
            h = k32.CreateNamedPipeW(
                r"\\.\pipe\lauren_fuzz_probe",
                3, 0, 1, 512, 512, 0, None)
            if h not in (-1, 0, None):
                self.gen.add_handle(h)
        except Exception:
            pass

        self._log("info", f"handle pool: {len(self.gen.handle_pool)} handles")

    # ------------------------------------------------------------------
    # Run
    # ------------------------------------------------------------------
    def run(self, pattern=None, max_attempts=None, rate_limit=200,
            per_syscall_iters=64, include_zw=False):
        t0 = time.time()

        self._log("info", "enumerating ntdll exports...")
        try:
            syscalls = enumerate_syscalls(include_zw=include_zw,
                                          pattern=pattern)
        except Exception as e:
            self._log("error", f"enumeration failed: {e}")
            return self.stats

        if not syscalls:
            self._log("error", "no syscalls matched")
            return self.stats

        self._log("info", f"{len(syscalls)} syscalls to fuzz")

        self._populate_handle_pool()

        # Resume from the last run's stopping point
        start_index = self._read_resume_index()
        if start_index >= len(syscalls):
            start_index = 0
        if start_index:
            self._log("info",
                      f"resuming from syscall index {start_index} "
                      f"({syscalls[start_index].name})")

        min_interval = 1.0 / rate_limit if rate_limit else 0.0

        for idx in range(start_index, len(syscalls)):
            if self._stop.is_set():
                break
            sc = syscalls[idx]
            self._log("info", f"[{idx+1}/{len(syscalls)}] {sc.name} "
                              f"({sc.arg_count} args)")

            for _ in range(per_syscall_iters):
                if self._stop.is_set():
                    break
                if max_attempts is not None and \
                   self.stats["attempts"] >= max_attempts:
                    self._write_resume_index(idx)
                    self.stats["elapsed"] = time.time() - t0
                    return self.stats

                args = self.gen.generate(sc.arg_count)
                self._log_attempt(sc.name, args)
                self.stats["last_syscall"] = sc.name
                self.stats["attempts"] += 1

                try:
                    rc = sc.call(*args)
                except OSError as e:
                    # Userland exception. Not a kernel bugcheck, but
                    # interesting — record it.
                    self.stats["userland_exceptions"] += 1
                    if len(self.stats["unexpected_samples"]) < self._max_samples:
                        self.stats["unexpected_samples"].append({
                            "syscall": sc.name,
                            "reason": f"OSError: {e}",
                        })
                    self._log("warn", f"{sc.name} -> OSError: {e}")
                    continue
                except Exception as e:
                    self.stats["userland_exceptions"] += 1
                    if len(self.stats["unexpected_samples"]) < self._max_samples:
                        self.stats["unexpected_samples"].append({
                            "syscall": sc.name,
                            "reason": f"{type(e).__name__}: {e}",
                        })
                    continue

                # rc is the NTSTATUS return value
                rc_u = rc & 0xFFFFFFFF
                if rc_u == 0:
                    self.stats["success"] += 1
                elif rc_u in _EXPECTED_STATUSES:
                    self.stats["expected_error"] += 1
                else:
                    self.stats["unexpected_status"] += 1
                    if len(self.stats["unexpected_samples"]) < self._max_samples:
                        self.stats["unexpected_samples"].append({
                            "syscall": sc.name,
                            "reason": f"NTSTATUS {rc_u:#010x}",
                        })
                    self._log("warn",
                              f"{sc.name} -> NTSTATUS {rc_u:#010x}")

                if min_interval:
                    time.sleep(min_interval)

            # After finishing a syscall, record progress
            self._write_resume_index(idx + 1)

        self.stats["elapsed"] = time.time() - t0
        self._log("info",
                  f"done: {self.stats['attempts']} attempts, "
                  f"{self.stats['unexpected_status']} unusual statuses, "
                  f"{self.stats['userland_exceptions']} userland exceptions, "
                  f"{self.stats['elapsed']:.1f}s")
        return self.stats


# NTSTATUS values we treat as expected for a random-input call
_EXPECTED_STATUSES = {
    0x00000000,  # STATUS_SUCCESS
    0xC000000D,  # STATUS_INVALID_PARAMETER
    0xC0000008,  # STATUS_INVALID_HANDLE
    0xC0000034,  # STATUS_OBJECT_NAME_NOT_FOUND
    0xC0000035,  # STATUS_OBJECT_NAME_COLLISION
    0xC0000022,  # STATUS_ACCESS_DENIED
    0xC0000023,  # STATUS_BUFFER_TOO_SMALL
    0xC0000004,  # STATUS_INFO_LENGTH_MISMATCH
    0xC0000002,  # STATUS_NOT_IMPLEMENTED
    0xC00000BB,  # STATUS_NOT_SUPPORTED
    0xC0000010,  # STATUS_INVALID_DEVICE_REQUEST
    0xC0000011,  # STATUS_END_OF_FILE
    0xC0000024,  # STATUS_TYPE_MISMATCH
    0xC00000A3,  # STATUS_DEVICE_NOT_READY
    0x80000005,  # STATUS_BUFFER_OVERFLOW
    0x80000006,  # STATUS_NO_MORE_ENTRIES
    0x40000000,  # STATUS_OBJECT_NAME_EXISTS
}
