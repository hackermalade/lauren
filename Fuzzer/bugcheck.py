"""
Fuzzer/bugcheck.py

Bugcheck code -> category lookup. Data only, no logic beyond
classification and severity.

Sources: Microsoft Bug Check Code Reference, MSDN, and public writeups
of individual codes. This is a subset; the table covers the codes a
driver fuzzer will see most often.
"""

# code -> (name, category, meaning)
BUGCHECKS = {
    0x0000000A: ("IRQL_NOT_LESS_OR_EQUAL", "irql",
                 "Memory accessed at raised IRQL"),
    0x00000019: ("BAD_POOL_HEADER", "pool",
                 "Pool header corrupted — likely overflow or UAF"),
    0x0000001A: ("MEMORY_MANAGEMENT", "memory",
                 "Memory management fault — often pool corruption"),
    0x0000001E: ("KMODE_EXCEPTION_NOT_HANDLED", "memory",
                 "Unhandled exception in kernel mode"),
    0x0000003B: ("SYSTEM_SERVICE_EXCEPTION", "memory",
                 "Exception in a system call"),
    0x00000050: ("PAGE_FAULT_IN_NONPAGED_AREA", "memory",
                 "Access to non-present non-paged memory"),
    0x0000007E: ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "memory",
                 "Unhandled exception in a kernel thread"),
    0x0000007F: ("UNEXPECTED_KERNEL_MODE_TRAP", "hardware",
                 "Kernel trap"),
    0x000000C2: ("BAD_POOL_CALLER", "pool",
                 "Driver misused the pool API"),
    0x000000C4: ("DRIVER_VERIFIER_DETECTED_VIOLATION", "assertion",
                 "Driver Verifier caught a violation"),
    0x000000C5: ("DRIVER_CORRUPTED_EXPOOL", "pool",
                 "Driver corrupted pool at raised IRQL"),
    0x000000C6: ("DRIVER_CAUGHT_MODIFYING_FREED_POOL", "pool",
                 "Write to freed pool memory"),
    0x000000C7: ("TIMER_OR_DPC_INVALID", "other",
                 "Timer or DPC used incorrectly"),
    0x000000D1: ("DRIVER_IRQL_NOT_LESS_OR_EQUAL", "irql",
                 "Driver accessed paged memory at raised IRQL"),
    0x000000D5: ("DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL", "pool",
                 "Access to freed special pool"),
    0x000000D6: ("DRIVER_PAGE_FAULT_BEYOND_END_OF_ALLOCATION", "pool",
                 "Access past the end of an allocation"),
    0x000000E6: ("DRIVER_VERIFIER_DMA_VIOLATION", "assertion",
                 "DMA misuse caught by Driver Verifier"),
    0x000000EA: ("THREAD_STUCK_IN_DEVICE_DRIVER", "other",
                 "Driver thread deadlocked"),
    0x000000ED: ("UNMOUNTABLE_BOOT_VOLUME", "hardware",
                 "Boot volume unreadable"),
    0x000000EF: ("CRITICAL_PROCESS_DIED", "other",
                 "Critical process terminated"),
    0x000000F7: ("DRIVER_OVERRAN_STACK_BUFFER", "security",
                 "Stack buffer overflow — /GS canary tripped"),
    0x000000FC: ("ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", "security",
                 "DEP violation — execution of non-executable page"),
    0x0000010E: ("VIDEO_MEMORY_MANAGEMENT_INTERNAL", "other",
                 "Video subsystem internal error"),
    0x00000133: ("DPC_WATCHDOG_VIOLATION", "other",
                 "DPC or ISR exceeded its time budget"),
    0x00000139: ("KERNEL_SECURITY_CHECK_FAILURE", "security",
                 "Kernel integrity check failed — often GS canary"),
    0x0000013A: ("KERNEL_MODE_HEAP_CORRUPTION", "pool",
                 "Segment Heap detected corruption"),
    0x00000144: ("BUGCODE_NDIS_DRIVER", "other",
                 "NDIS driver bug"),
    0x0000014C: ("FATAL_ABNORMAL_RESET_ERROR", "hardware",
                 "Abnormal hardware reset"),
    0x00000191: ("PF_DETECTED_CORRUPTION", "memory",
                 "Page file corruption"),
    0x0000019C: ("WIN32K_POWER_WATCHDOG_TIMEOUT", "power",
                 "Win32k power transition timeout"),
    0x000001C8: ("ASSERT_FAILED", "assertion",
                 "Debug assertion failed"),
    0x000001D5: ("DRIVER_INITIALIZATION_FAILED", "other",
                 "Driver failed to initialise"),
    0x00000BFE: ("BC_BLUETOOTH_VERIFIER_FAULT", "assertion",
                 "Bluetooth verifier"),
}


# category -> severity
_SEVERITY = {
    "pool":      "HIGH",
    "security":  "HIGH",
    "memory":    "MEDIUM",
    "irql":      "MEDIUM",
    "assertion": "MEDIUM",
    "hardware":  "LOW",
    "power":     "LOW",
    "other":     "LOW",
}


def classify(bugcheck_code):
    """
    Return a dict describing the bugcheck code:
        {
            'code':      int,
            'name':      str,
            'category':  str,
            'meaning':   str,
        }
    Unknown codes return a generic entry with category 'other'.
    """
    entry = BUGCHECKS.get(bugcheck_code)
    if entry is None:
        return {
            "code": bugcheck_code,
            "name": f"UNKNOWN_{bugcheck_code:08X}",
            "category": "other",
            "meaning": "Unknown bugcheck code",
        }
    name, category, meaning = entry
    return {
        "code": bugcheck_code,
        "name": name,
        "category": category,
        "meaning": meaning,
    }


def severity(category):
    """Return 'HIGH', 'MEDIUM', or 'LOW' for a given category."""
    return _SEVERITY.get(category, "LOW")


def all_codes():
    """Return every known bugcheck code, sorted."""
    return sorted(BUGCHECKS.keys())


def all_categories():
    """Return every category name, sorted."""
    return sorted(set(v[1] for v in BUGCHECKS.values()))
