"""
Fuzzer/filefuzz.py

File-format fuzzer.

Takes a target executable and a directory of seed input files. Mutates
each seed, runs the target with the mutated file as its argument, and
watches for crashes.

Before fuzzing starts, the target is validated:
  - .exe / no extension → run directly
  - .dll                 → wrap in rundll32.exe
  - .sys / driver        → refuse; kernel drivers can't be launched
                            from userland
  - anything else        → refuse with a clear message

Crash detection: the child process exits with a Windows exception code
(0xC0000005 access violation, 0xC0000409 stack buffer overrun, etc.) or
is killed by a signal on POSIX.
"""

import os
import random
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from .generators import BufferGenerators


CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

# Windows exception codes we treat as crashes
WIN_CRASH_CODES = {
    0xC0000005,  # access violation
    0xC000001D,  # illegal instruction
    0xC0000017,  # no memory
    0xC0000022,  # access denied in a bad way
    0xC000008C,  # array bounds exceeded
    0xC0000094,  # integer divide by zero
    0xC0000095,  # integer overflow
    0xC0000096,  # privileged instruction
    0xC00000FD,  # stack overflow
    0xC0000374,  # heap corruption
    0xC0000409,  # stack buffer overrun (GS)
    0xC0000602,  # fail fast
}


def is_crash_returncode(code):
    if code is None:
        return False
    if os.name == "nt":
        unsigned = code & 0xFFFFFFFF
        if unsigned in WIN_CRASH_CODES:
            return True
        if unsigned >= 0x80000000:
            return True
    else:
        if code < 0:
            return True
    return False


# ---------------------------------------------------------------------------
# PE classification
# ---------------------------------------------------------------------------
PE_MACHINE_I386 = 0x014C
PE_MACHINE_AMD64 = 0x8664
PE_MACHINE_ARM = 0x01C0
PE_MACHINE_ARM64 = 0xAA64

IMAGE_FILE_RELOCS_STRIPPED = 0x0001
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_SYSTEM = 0x1000       # driver
IMAGE_FILE_DLL = 0x2000


class TargetError(Exception):
    """Raised when the fuzzer can't be pointed at a target."""


def classify_pe(path):
    """
    Return a dict describing what kind of PE the file is, or None if it
    isn't a PE at all.

        {
            'kind':     'exe' | 'dll' | 'driver' | 'unknown-pe',
            'machine':  int,
            'bitness':  32 | 64 | None,
            'arch':     'x86' | 'x64' | 'arm' | 'arm64' | 'unknown',
        }
    """
    try:
        with open(path, "rb") as f:
            head = f.read(0x400)
    except OSError:
        return None

    if len(head) < 0x40 or head[:2] != b"MZ":
        return None

    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    if e_lfanew + 0x18 > len(head):
        return None
    if head[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None

    coff = e_lfanew + 4
    machine = struct.unpack_from("<H", head, coff + 0)[0]
    characteristics = struct.unpack_from("<H", head, coff + 18)[0]

    bitness = None
    arch = "unknown"
    if machine == PE_MACHINE_I386:
        bitness, arch = 32, "x86"
    elif machine == PE_MACHINE_AMD64:
        bitness, arch = 64, "x64"
    elif machine in (PE_MACHINE_ARM, 0x01C4):
        bitness, arch = 32, "arm"
    elif machine == PE_MACHINE_ARM64:
        bitness, arch = 64, "arm64"

    is_dll = bool(characteristics & IMAGE_FILE_DLL)
    is_driver = bool(characteristics & IMAGE_FILE_SYSTEM)
    is_exe = bool(characteristics & IMAGE_FILE_EXECUTABLE_IMAGE)

    if is_driver:
        kind = "driver"
    elif is_dll:
        kind = "dll"
    elif is_exe:
        kind = "exe"
    else:
        kind = "unknown-pe"

    return {
        "kind": kind,
        "machine": machine,
        "bitness": bitness,
        "arch": arch,
        "characteristics": characteristics,
    }


# ---------------------------------------------------------------------------
# FileFuzzer
# ---------------------------------------------------------------------------
class FileFuzzer:
    """
    Fuzz a program that reads files. Runs on the worker thread.
    Caller is responsible for telling it when to stop via .stop().
    """

    def __init__(self, target, seed_dir=None, log_callback=None):
        self.target = Path(target)
        self.seed_dir = Path(seed_dir) if seed_dir else None
        self._external_log = log_callback or (lambda lvl, msg: None)
        self.gen = BufferGenerators()

        # Effective executable to launch. Normally the same as self.target,
        # but for DLLs we substitute a wrapper.
        self._effective_exe = None

        self._stop = threading.Event()
        self.stats = {
            "attempts": 0,
            "crashes": 0,
            "timeouts": 0,
            "elapsed": 0.0,
            "crash_samples": [],
        }
        self._max_samples = 30
        self._tmpdir = None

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
    # Target validation
    # ------------------------------------------------------------------
    def _resolve_target(self):
        """
        Decide what to actually launch. Raise TargetError if the target
        can't be run.
        """
        if not self.target.exists():
            raise TargetError(f"target not found: {self.target}")
        if self.target.is_dir():
            raise TargetError(
                f"target is a directory, not an executable: {self.target}")

        info = classify_pe(self.target)

        # Not a PE at all
        if info is None:
            suffix = self.target.suffix.lower()
            if suffix in (".exe", ".com", ".bat", ".cmd"):
                # Let the OS decide — some .bat/.cmd files run fine
                self._effective_exe = str(self.target)
                return
            if suffix == ".py":
                self._effective_exe = None  # handled specially in _run_one
                return
            raise TargetError(
                f"{self.target.name} is not a PE file and has no known "
                f"interpreter (suffix {suffix!r}). "
                f"Point the fuzzer at a .exe, .dll, or a script with a "
                f"known extension.")

        arch = info["arch"]

        if info["kind"] == "driver":
            raise TargetError(
                f"{self.target.name} is a Windows kernel driver "
                f"({arch}). Drivers are loaded by the kernel, not launched "
                f"from userland. To fuzz a driver, use the driver mode "
                f"(Fuzzer tab → Fuzz Driver, or `fuzz <device-name>`).")

        if info["kind"] == "dll":
            if not _is_64bit_python() and info["bitness"] == 64:
                raise TargetError(
                    f"{self.target.name} is a 64-bit DLL but your Python is "
                    f"32-bit. rundll32 won't load it from a 32-bit host.")
            rundll32 = _find_rundll32()
            if rundll32 is None:
                raise TargetError(
                    f"{self.target.name} is a DLL; no rundll32.exe found "
                    f"to host it.")
            self._effective_exe = rundll32
            self._log("info",
                      f"target is a DLL; will run under {rundll32}")
            return

        if info["kind"] == "exe":
            if info["bitness"] == 64 and not _is_64bit_python():
                raise TargetError(
                    f"{self.target.name} is a 64-bit executable but your "
                    f"Python is 32-bit. subprocess.run will fail with "
                    f"WinError 129.")
            self._effective_exe = str(self.target)
            return

        raise TargetError(
            f"{self.target.name} is a PE file but not an executable, DLL, "
            f"or driver (characteristics = {info['characteristics']:#x}).")

    # ------------------------------------------------------------------
    def _load_seeds(self):
        seeds = []
        if self.seed_dir and self.seed_dir.exists():
            for p in sorted(self.seed_dir.rglob("*")):
                if p.is_file() and p.stat().st_size < 1024 * 1024:
                    try:
                        seeds.append(p.read_bytes())
                    except Exception:
                        pass
        if not seeds:
            seeds = [
                self.gen.ascii_pattern(256),
                self.gen.pattern(256),
                b"\x00" * 256,
            ]
        self._log("info", f"loaded {len(seeds)} seed(s)")
        return seeds

    # ------------------------------------------------------------------
    def _build_argv(self, input_path):
        """Return the argv list to launch, given the effective exe."""
        target = self.target
        exe = self._effective_exe

        # Script with a known interpreter
        if exe is None and target.suffix.lower() == ".py":
            return ["python", str(target), str(input_path)]

        # DLL under rundll32: rundll32 cannot pass arbitrary argv cleanly;
        # we call it with the file as the "command line" argument. Most
        # fuzzable DLL exports aren't reachable this way, so this is a
        # best-effort path.
        if target.suffix.lower() == ".dll":
            return [exe, str(target), str(input_path)]

        return [exe, str(input_path)]

    # ------------------------------------------------------------------
    def _run_one(self, data, timeout=5.0):
        if self._tmpdir is None:
            self._tmpdir = Path(tempfile.mkdtemp(prefix="lauren_fuzz_"))

        input_path = self._tmpdir / "input.bin"
        try:
            input_path.write_bytes(data)
        except Exception as e:
            self._log("warn", f"could not write input: {e}")
            return False, None

        argv = self._build_argv(input_path)

        try:
            proc = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            self.stats["timeouts"] += 1
            return False, None
        except OSError as e:
            # Includes WinError 129 and friends. Log once and stop the
            # run so we don't spam the same error 1000 times.
            self._log("error", f"cannot launch {argv[0]}: {e}")
            self._stop.set()
            return False, None
        except Exception as e:
            self._log("warn", f"exec failed: {e}")
            return False, None

        return is_crash_returncode(rc), rc

    # ------------------------------------------------------------------
    def run(self, max_attempts=None, rate_limit=None, intensity=8):
        t0 = time.time()

        try:
            self._resolve_target()
        except TargetError as e:
            self._log("error", str(e))
            self.stats["elapsed"] = time.time() - t0
            return self.stats

        self._log("info", f"fuzzing {self.target.name}")

        seeds = self._load_seeds()
        min_interval = 1.0 / rate_limit if rate_limit else 0.0

        try:
            while not self._stop.is_set():
                if max_attempts is not None and \
                   self.stats["attempts"] >= max_attempts:
                    break

                seed = random.choice(seeds)
                data = self.gen.mutate(seed, intensity=intensity)
                crashed, rc = self._run_one(data)
                self.stats["attempts"] += 1

                if crashed:
                    self.stats["crashes"] += 1
                    sample = {
                        "attempt": self.stats["attempts"],
                        "size": len(data),
                        "return_code": rc,
                        "data": data[:4096],
                    }
                    if len(self.stats["crash_samples"]) < self._max_samples:
                        self.stats["crash_samples"].append(sample)
                    if isinstance(rc, int) and rc >= 0:
                        self._log("crash",
                                  f"attempt {self.stats['attempts']}  "
                                  f"size={len(data)}  rc={rc:#010x}")
                    else:
                        self._log("crash",
                                  f"attempt {self.stats['attempts']}  "
                                  f"size={len(data)}  rc={rc}")

                    if self._tmpdir is not None:
                        crash_dir = self._tmpdir / "crashes"
                        crash_dir.mkdir(exist_ok=True)
                        crash_path = (crash_dir /
                                      f"crash_{self.stats['crashes']:04d}.bin")
                        try:
                            crash_path.write_bytes(data)
                        except Exception:
                            pass

                if min_interval:
                    time.sleep(min_interval)
        except Exception as e:
            self._log("error", f"loop failed: {e}")
        finally:
            self.stats["elapsed"] = time.time() - t0
            if self._tmpdir:
                self._log("info",
                          f"crash samples in {self._tmpdir / 'crashes'}")
            self._log(
                "info",
                f"done: {self.stats['attempts']} attempts, "
                f"{self.stats['crashes']} crashes, "
                f"{self.stats['elapsed']:.1f}s")

        return self.stats


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _is_64bit_python():
    import struct as _s
    return _s.calcsize("P") == 8


def _find_rundll32():
    """Locate rundll32.exe in System32."""
    kernel32 = ctypes.windll.kernel32 if os.name == "nt" else None
    if kernel32 is None:
        return None
    import ctypes as _c
    buf = _c.create_unicode_buffer(260)
    kernel32.GetSystemDirectoryW(buf, 260)
    p = Path(buf.value) / "rundll32.exe"
    return str(p) if p.exists() else None


# ctypes import is used by _find_rundll32, but I don't want a top-level
# ctypes import just for that. Do it lazily inside the function.
import ctypes  # noqa: E402
