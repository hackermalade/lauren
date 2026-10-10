"""
Fuzzer/crash.py

Minidump collection and parsing.

Windows writes a .dmp file to C:\\Windows\\Minidump on every kernel
bugcheck. We don't need dbghelp or WinDbg to read the interesting parts
— the bugcheck code and faulting address are in the minidump's exception
stream, which is a fixed-layout structure we can parse directly.

Layout (see MINIDUMP_HEADER in dbghelp.h / minidumpapiset.h):

    MINIDUMP_HEADER:
        Signature              u32   'MDMP' = 0x504D444D
        Version                u32
        NumberOfStreams        u32
        StreamDirectoryRva     u32
        CheckSum               u32
        TimeDateStamp          u32
        Flags                  u64

    MINIDUMP_DIRECTORY (12 bytes each, at StreamDirectoryRva):
        StreamType             u32
        Location.DataSize      u32
        Location.Rva           u32

    MINIDUMP_EXCEPTION_STREAM (StreamType 6):
        ThreadId               u32
        __alignment            u32
        ExceptionRecord        MINIDUMP_EXCEPTION   (152 bytes)
        ThreadContext          MINIDUMP_LOCATION_DESCRIPTOR (8 bytes)

    MINIDUMP_EXCEPTION (152 bytes):
        ExceptionCode          u32
        ExceptionFlags         u32
        ExceptionRecord        u64
        ExceptionAddress       u64
        NumberParameters       u32
        __unusedAlignment      u32
        ExceptionInformation   u64[15]
"""

import ctypes
import ctypes.wintypes as wt
import struct
from pathlib import Path


DEFAULT_MINIDUMP_DIR = r"C:\Windows\Minidump"

MINIDUMP_SIGNATURE = 0x504D444D   # 'MDMP' little-endian
MINIDUMP_STREAM_TYPE_EXCEPTION = 6


class MINIDUMP_HEADER(ctypes.Structure):
    _fields_ = [
        ("Signature", wt.DWORD),
        ("Version", wt.DWORD),
        ("NumberOfStreams", wt.DWORD),
        ("StreamDirectoryRva", wt.DWORD),
        ("CheckSum", wt.DWORD),
        ("TimeDateStamp", wt.DWORD),
        ("Flags", ctypes.c_ulonglong),
    ]


class MINIDUMP_EXCEPTION(ctypes.Structure):
    _fields_ = [
        ("ExceptionCode", wt.DWORD),
        ("ExceptionFlags", wt.DWORD),
        ("ExceptionRecord", ctypes.c_ulonglong),
        ("ExceptionAddress", ctypes.c_ulonglong),
        ("NumberParameters", wt.DWORD),
        ("__unusedAlignment", wt.DWORD),
        ("ExceptionInformation", ctypes.c_ulonglong * 15),
    ]


# ===========================================================================
# Discovery
# ===========================================================================
def list_minidumps(dir_path=DEFAULT_MINIDUMP_DIR):
    """Return every .dmp file in the minidump directory, oldest first."""
    p = Path(dir_path)
    if not p.exists():
        return []
    try:
        return sorted(p.glob("*.dmp"), key=lambda f: f.stat().st_mtime)
    except OSError:
        return []


def collect_new_minidumps(before_names, dir_path=DEFAULT_MINIDUMP_DIR):
    """
    Return minidumps that appeared since `before_names` was captured.
    `before_names` is a set of filenames.
    """
    if before_names is None:
        before_names = set()
    return [f for f in list_minidumps(dir_path)
            if f.name not in before_names]


# ===========================================================================
# Parsing
# ===========================================================================
def read_minidump_bugcheck(path):
    """
    Parse the exception stream of a minidump.

    Returns a dict:
        {
            'code':     int,          # bugcheck / exception code
            'address':  int,          # faulting instruction address
            'params':   [int, ...],   # first N of ExceptionInformation
        }

    Returns None if the file isn't a valid minidump or doesn't contain an
    exception stream.
    """
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None

    if len(data) < ctypes.sizeof(MINIDUMP_HEADER):
        return None

    header = MINIDUMP_HEADER.from_buffer_copy(data)
    if header.Signature != MINIDUMP_SIGNATURE:
        return None

    dir_off = header.StreamDirectoryRva
    if dir_off <= 0 or dir_off >= len(data):
        return None

    for i in range(header.NumberOfStreams):
        entry_off = dir_off + i * 12
        if entry_off + 12 > len(data):
            break
        try:
            stream_type, size, rva = struct.unpack_from(
                "<III", data, entry_off)
        except struct.error:
            break

        if stream_type != MINIDUMP_STREAM_TYPE_EXCEPTION:
            continue

        # ExceptionRecord starts 8 bytes into the stream
        # (ThreadId u32, __alignment u32).
        exc_off = rva + 8
        exc_size = ctypes.sizeof(MINIDUMP_EXCEPTION)
        if exc_off < 0 or exc_off + exc_size > len(data):
            return None

        exc = MINIDUMP_EXCEPTION.from_buffer_copy(data, exc_off)
        n = min(exc.NumberParameters, 15)
        return {
            "code": exc.ExceptionCode,
            "address": exc.ExceptionAddress,
            "params": list(exc.ExceptionInformation[:n]),
        }

    return None


# ===========================================================================
# Convenience
# ===========================================================================
def read_all_new(before_names, dir_path=DEFAULT_MINIDUMP_DIR):
    """
    Collect every new minidump and return a list of parsed crash dicts.

    Each entry is:
        {
            'minidump': str,      # path to the .dmp file
            'code':     int,      # bugcheck code (or None)
            'address':  int,      # faulting address (or None)
            'params':   [int],
        }

    Dumps that couldn't be parsed still appear, with code/address None,
    so the caller knows the file existed.
    """
    out = []
    for d in collect_new_minidumps(before_names, dir_path):
        info = read_minidump_bugcheck(d)
        if info is None:
            out.append({
                "minidump": str(d),
                "code": None,
                "address": None,
                "params": [],
            })
        else:
            out.append({
                "minidump": str(d),
                "code": info["code"],
                "address": info["address"],
                "params": info["params"],
            })
    return out
