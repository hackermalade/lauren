"""
Fuzzer/harness.py

Driver harness: opens a device by name, sends IOCTLs, logs errors.

Rate-limited. Kill-switch aware. Never sends executable content. The
harness doesn't decide what to fuzz; it just runs whatever strategy
the caller provides and records the outcome of each attempt.
"""

import ctypes
import ctypes.wintypes as wt
import threading
import time


GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
INVALID_HANDLE_VALUE = -1

# Errors a driver returns in normal operation. Anything outside this
# set is interesting and worth logging.
_NORMAL_ERRORS = {
    1,    # ERROR_INVALID_FUNCTION
    5,    # ERROR_ACCESS_DENIED
    6,    # ERROR_INVALID_HANDLE
    50,   # ERROR_NOT_SUPPORTED
    87,   # ERROR_INVALID_PARAMETER
    122,  # ERROR_INSUFFICIENT_BUFFER
    998,  # ERROR_NOACCESS
}


class DriverHandle:
    """A single open handle to a device. Tries the standard device
    path forms until one opens."""

    def __init__(self, name):
        self.name = name
        self.handle = None
        self.opened_path = None
        self.kernel32 = ctypes.windll.kernel32

    def open(self):
        candidates = [
            f"\\\\.\\{self.name}",
            f"\\\\.\\{self.name.upper()}",
            f"\\\\.\\{self.name.lower()}",
            f"\\Device\\{self.name}",
        ]
        for path in candidates:
            h = self.kernel32.CreateFileW(
                path,
                GENERIC_READ | GENERIC_WRITE,
                3,  # FILE_SHARE_READ | FILE_SHARE_WRITE
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            if h not in (INVALID_HANDLE_VALUE, 0, None):
                self.handle = h
                self.opened_path = path
                return True
        return False

    def close(self):
        if self.handle:
            try:
                self.kernel32.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None

    def device_io_control(self, code, in_buf, out_size=0):
        """
        Send one DeviceIoControl. Returns (success_bool, error_code).
        in_buf may be bytes, a ctypes buffer, or None.
        """
        bytes_returned = wt.DWORD(0)

        if in_buf is None:
            in_ptr = None
            in_len = 0
        else:
            in_ptr = in_buf
            try:
                in_len = len(in_buf)
            except TypeError:
                in_len = ctypes.sizeof(in_buf)

        if out_size > 0:
            out_buf = ctypes.create_string_buffer(out_size)
        else:
            out_buf = None

        ok = self.kernel32.DeviceIoControl(
            self.handle, code,
            in_ptr, in_len,
            out_buf, out_size,
            ctypes.byref(bytes_returned), None,
        )
        return bool(ok), ctypes.GetLastError()


class Harness:
    """
    Run a fuzzing strategy against a driver.

    A strategy is any iterable that yields (ioctl_code, in_buffer,
    out_size) tuples. The harness pulls one at a time, sends it,
    records the outcome, and sleeps to hit the target rate.
    """

    def __init__(self, driver_name, log_callback=None):
        self.driver_name = driver_name
        self._external_log = log_callback or (lambda level, msg: None)
        self.log = self._log
        self.driver = DriverHandle(driver_name)
        self._stop = threading.Event()
        self.stats = {
            "attempts": 0,
            "normal_errors": 0,
            "unusual_errors": 0,
            "success": 0,
            "elapsed": 0.0,
            "unusual_samples": [],
        }
        self._max_unusual_samples = 50

    def _log(self, level, message):
        try:
            self._external_log(level, message)
        except Exception:
            pass

    def stop(self):
        self._stop.set()

    def stopped(self):
        return self._stop.is_set()

    # ------------------------------------------------------------------
    def run(self, strategy, rate_limit=None, max_attempts=None):
        """
        Consume the strategy, sending each input. Blocks until the
        strategy is exhausted, the stop flag is set, or max_attempts
        is reached. Returns the stats dict.
        """
        t0 = time.time()

        if not self.driver.open():
            self.log("error",
                     f"could not open any device path for '{self.driver_name}'")
            self.stats["elapsed"] = 0.0
            return self.stats

        self.log("info", f"opened {getattr(self.driver, 'opened_path', '?')}")

        min_interval = (1.0 / rate_limit) if rate_limit else 0.0

        try:
            for ioctl_code, in_buf, out_size in strategy:
                if self._stop.is_set():
                    break
                if max_attempts is not None and \
                   self.stats["attempts"] >= max_attempts:
                    break

                ok, err = self.driver.device_io_control(
                    ioctl_code, in_buf, out_size)
                self.stats["attempts"] += 1

                if ok:
                    self.stats["success"] += 1
                elif err in _NORMAL_ERRORS:
                    self.stats["normal_errors"] += 1
                else:
                    self.stats["unusual_errors"] += 1
                    if len(self.stats["unusual_samples"]) < self._max_unusual_samples:
                        self.stats["unusual_samples"].append({
                            "ioctl": hex(ioctl_code),
                            "in_size": len(in_buf) if in_buf else 0,
                            "out_size": out_size,
                            "error": err,
                        })
                    self.log(
                        "warn",
                        f"ioctl={ioctl_code:#010x} "
                        f"in={len(in_buf) if in_buf else 0} "
                        f"out={out_size} err={err}")

                if min_interval:
                    time.sleep(min_interval)
        except Exception as e:
            self.log("error", f"harness loop failed: {e}")
        finally:
            self.driver.close()
            self.stats["elapsed"] = time.time() - t0
            self.log(
                "info",
                f"closed after {self.stats['attempts']} attempts "
                f"in {self.stats['elapsed']:.1f}s")

        return self.stats
