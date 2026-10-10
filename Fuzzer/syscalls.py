"""
Syscall enumeration and invocation.

Windows' kernel entry points are exported by ntdll.dll as Nt* and Zw*
functions. A userland process invokes them the normal way (the same
path any Windows application uses when it calls CreateFile, etc. — that
call ultimately goes through NtCreateFile). This module enumerates
those exports and builds a callable wrapper for each one, so the fuzzer
can call them with generated arguments.

This is not a syscall-bypass. Nothing here manually issues int 2e or
syscall instructions. Everything goes through ntdll's own stubs, which
is exactly how legitimate kernel testing works.

Sources for the syscall set: the export table of ntdll.dll on the
running system. Nothing is hardcoded, so the set matches the OS.
"""

import ctypes
import ctypes.wintypes as wt
import re
import struct
from pathlib import Path

from .generators import BufferGenerators


NTSTATUS = ctypes.c_long
STATUS_SUCCESS = 0x00000000
STATUS_INVALID_PARAMETER = 0xC000000D


# Arg count table for common syscalls. Fallback is 12 (the max the
# x64 Windows calling convention will pass in registers + stack
# before the callee starts ignoring them). This is a hint, not a
# correctness requirement — passing too many args is harmless.
_ARG_HINTS = {
    "NtClose": 1,
    "NtCreateFile": 11,
    "NtOpenFile": 6,
    "NtReadFile": 9,
    "NtWriteFile": 9,
    "NtDeviceIoControlFile": 10,
    "NtFsControlFile": 10,
    "NtQueryInformationFile": 5,
    "NtSetInformationFile": 5,
    "NtQuerySystemInformation": 4,
    "NtSetSystemInformation": 3,
    "NtQueryVolumeInformationFile": 5,
    "NtAllocateVirtualMemory": 6,
    "NtFreeVirtualMemory": 4,
    "NtProtectVirtualMemory": 5,
    "NtQueryVirtualMemory": 6,
    "NtCreateSection": 7,
    "NtMapViewOfSection": 10,
    "NtUnmapViewOfSection": 2,
    "NtOpenProcess": 4,
    "NtOpenThread": 4,
    "NtQueryInformationProcess": 5,
    "NtSetInformationProcess": 4,
    "NtQueryInformationThread": 5,
    "NtSetInformationThread": 4,
    "NtCreateKey": 7,
    "NtOpenKey": 3,
    "NtDeleteKey": 1,
    "NtQueryValueKey": 6,
    "NtSetValueKey": 6,
    "NtEnumerateKey": 6,
    "NtEnumerateValueKey": 6,
    "NtCreateMutant": 4,
    "NtCreateEvent": 5,
    "NtCreateSemaphore": 5,
    "NtCreateTimer": 4,
    "NtWaitForSingleObject": 3,
    "NtWaitForMultipleObjects": 5,
    "NtSignalAndWaitForSingleObject": 4,
    "NtCreateThreadEx": 11,
    "NtTerminateThread": 2,
    "NtTerminateProcess": 2,
    "NtSuspendThread": 2,
    "NtResumeThread": 2,
    "NtQueryDirectoryFile": 11,
    "NtCreateDirectoryObject": 3,
    "NtOpenDirectoryObject": 3,
    "NtCreateSymbolicLinkObject": 4,
    "NtCreatePort": 5,
    "NtConnectPort": 8,
    "NtRequestPort": 2,
    "NtReplyPort": 2,
    "NtAcceptConnectPort": 6,
    "NtCompleteConnectPort": 1,
    "NtListenPort": 2,
    "NtRegisterThreadTerminatePort": 1,
    "NtAlpcCreatePort": 3,
    "NtAlpcConnectPort": 11,
    "NtAlpcSendWaitReceivePort": 9,
}


class Syscall:
    __slots__ = ("name", "address", "arg_count", "fn")

    def __init__(self, name, address, arg_count):
        self.name = name
        self.address = address
        self.arg_count = arg_count
        # Build a ctypes callable. Microsoft x64 calling convention:
        # first 4 args in RCX/RDX/R8/R9, rest on the stack. Passing up
        # to 12 works; the callee ignores what it doesn't use.
        self.fn = ctypes.WINFUNCTYPE(
            NTSTATUS,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        )(address)

    def call(self, *args):
        """Call with the given args, padded to 12 with zeros."""
        padded = list(args) + [0] * (12 - len(args))
        return self.fn(*padded[:12])


# ---------------------------------------------------------------------------
# ntdll export enumeration
# ---------------------------------------------------------------------------
def _enum_exports_pefile(ntdll_path):
    """Try pefile first — it's cleaner. Returns list of (name, rva)."""
    try:
        import pefile
    except ImportError:
        return None
    try:
        pe = pefile.PE(str(ntdll_path), fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            return None
        out = []
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                out.append((exp.name.decode("ascii", "replace"),
                            exp.address))
        pe.close()
        return out
    except Exception:
        return None


def _enum_exports_manual(ntdll_path):
    """
    Fallback: parse the PE export directory by hand. Returns
    list of (name, rva).
    """
    with open(ntdll_path, "rb") as f:
        data = f.read()

    if data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None

    coff = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:
        dd_off = opt + 112
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    elif magic == 0x10B:
        dd_off = opt + 96
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
    else:
        return None

    export_rva, export_size = struct.unpack_from("<II", data, dd_off)
    if export_rva == 0:
        return []

    sec_off = opt + opt_size
    sections = []
    for i in range(num_sections):
        base = sec_off + i * 40
        if base + 40 > len(data):
            break
        vaddr = struct.unpack_from("<I", data, base + 12)[0]
        vsize = struct.unpack_from("<I", data, base + 8)[0]
        raw_off = struct.unpack_from("<I", data, base + 20)[0]
        raw_size = struct.unpack_from("<I", data, base + 16)[0]
        sections.append((vaddr, vsize, raw_off, raw_size))

    def rva_to_off(rva):
        for vaddr, vsize, raw_off, raw_size in sections:
            if vaddr <= rva < vaddr + max(vsize, raw_size):
                return raw_off + (rva - vaddr)
        return None

    exp_off = rva_to_off(export_rva)
    if exp_off is None:
        return []

    num_names = struct.unpack_from("<I", data, exp_off + 24)[0]
    addr_of_funcs_rva = struct.unpack_from("<I", data, exp_off + 28)[0]
    addr_of_names_rva = struct.unpack_from("<I", data, exp_off + 32)[0]
    addr_of_ordinals_rva = struct.unpack_from("<I", data, exp_off + 36)[0]

    funcs_off = rva_to_off(addr_of_funcs_rva)
    names_off = rva_to_off(addr_of_names_rva)
    ords_off = rva_to_off(addr_of_ordinals_rva)
    if funcs_off is None or names_off is None or ords_off is None:
        return []

    out = []
    for i in range(num_names):
        name_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
        ordinal = struct.unpack_from("<H", data, ords_off + i * 2)[0]
        name_off = rva_to_off(name_rva)
        if name_off is None:
            continue
        end = data.find(b"\x00", name_off)
        if end == -1:
            continue
        name = data[name_off:end].decode("ascii", "replace")
        func_rva = struct.unpack_from("<I", data, funcs_off + ordinal * 4)[0]
        out.append((name, func_rva))
    return out


def enumerate_syscalls(include_zw=True, pattern=None):
    """
    Return a list of Syscall objects for Nt* (and optionally Zw*)
    functions exported by the running system's ntdll.dll.

    pattern: optional regex. If given, only names matching are kept.
    """
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_unicode_buffer(260)
    kernel32.GetSystemDirectoryW(buf, 260)
    ntdll_path = Path(buf.value) / "ntdll.dll"
    if not ntdll_path.exists():
        raise RuntimeError(f"ntdll.dll not found at {ntdll_path}")

    exports = _enum_exports_pefile(ntdll_path)
    if exports is None:
        exports = _enum_exports_manual(ntdll_path)
    if exports is None:
        raise RuntimeError("could not parse ntdll.dll exports")

    # Load ntdll and resolve addresses
    ntdll = ctypes.WinDLL(str(ntdll_path))
    handle = ntdll._handle if hasattr(ntdll, "_handle") else None
    if handle is None:
        # Fallback: find the loaded module
        import ctypes.wintypes
        handle = kernel32.GetModuleHandleW("ntdll.dll")
    base = handle

    rx = re.compile(pattern) if pattern else None
    out = []

    for name, rva in exports:
        if not (name.startswith("Nt") or name.startswith("Zw")):
            continue
        if not include_zw and name.startswith("Zw"):
            continue
        if name.startswith("Ntdll") or name.startswith("NtCurrent"):
            continue
        if rx and not rx.search(name):
            continue
        addr = base + rva
        arg_count = _ARG_HINTS.get(name, 12)
        try:
            out.append(Syscall(name, addr, arg_count))
        except Exception:
            continue
    return out


# ---------------------------------------------------------------------------
# Argument generation
# ---------------------------------------------------------------------------
class ArgGenerator:
    """
    Generates argument values for a syscall. The generator has no
    knowledge of what the syscall does — it just produces integers
    and pointers.
    """

    def __init__(self):
        self.buf = BufferGenerators()
        # A pool of handles the fuzzer has opened, to pass as args.
        # Empty by default; kernelfuzz populates it.
        self.handle_pool = []
        # Kept alive so pointers stay valid.
        self._live_buffers = []

    def add_handle(self, h):
        if h and h != -1:
            self.handle_pool.append(h)

    def _alloc_buffer(self, size):
        b = ctypes.create_string_buffer(size)
        self._live_buffers.append(b)
        # Cap the pool so long runs don't leak
        if len(self._live_buffers) > 4096:
            self._live_buffers = self._live_buffers[-2048:]
        return ctypes.addressof(b)

    def _random_buffer_address(self):
        size = self.buf.boundary_sizes()[
            __import__("random").randint(0, 20)]
        return self._alloc_buffer(max(1, min(size, 4096)))

    def generate(self, count):
        """
        Return `count` argument values. Mix of: zero, small ints,
        large ints, handles, buffer pointers, null, -1.
        """
        import random
        args = []
        for _ in range(count):
            kind = random.choices(
                ["zero", "small_int", "large_int", "handle",
                 "buffer_ptr", "null", "minus_one", "buffer_ptr"],
                weights=[10, 25, 15, 15, 20, 5, 5, 15],
            )[0]
            if kind == "zero":
                args.append(0)
            elif kind == "small_int":
                args.append(random.randint(0, 64))
            elif kind == "large_int":
                args.append(random.randint(0x10000, 0xFFFFFFFF))
            elif kind == "handle":
                if self.handle_pool:
                    args.append(random.choice(self.handle_pool))
                else:
                    args.append(random.choice([0, 4, 8, 0xDEADBEEF]))
            elif kind == "buffer_ptr":
                args.append(self._random_buffer_address())
            elif kind == "null":
                args.append(0)
            elif kind == "minus_one":
                args.append(0xFFFFFFFFFFFFFFFF)
        return args
