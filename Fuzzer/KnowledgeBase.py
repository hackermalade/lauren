"""
Fuzzer/KnowledgeBase.py

Educational reference for Windows kernel vulnerability classes.

This module contains explanations only. It describes what each class
of kernel bug is, how it typically manifests, why developers introduce
it, how attackers in general terms abuse that class of bug, and — most
importantly — how to prevent and detect it.

No exploit code. No shellcode. No step-by-step instructions against a
specific target. The exploit discussions are at the same level of
detail as a Microsoft Security Response Center advisory or a CVE
description: they tell you what the class is and how to defend
against it, not how to weaponize an instance.
"""


DISCLAIMER = """\
================================================================================
                        LEGAL AND ETHICAL USE NOTICE
================================================================================

This knowledge base is provided for DEFENSIVE and EDUCATIONAL purposes
only. It exists so that:

    * Driver developers understand the classes of bugs they must avoid.
    * Security reviewers know what patterns to look for in code review.
    * Incident responders can recognise the signatures of exploitation.
    * Students learning Windows kernel security have a single reference
      that stays at the conceptual level.

IT DOES NOT CONTAIN EXPLOIT CODE. There is no shellcode in this file,
no working proof-of-concept, and no step-by-step recipe that could be
followed to compromise a specific system. Everything here is at the
level of publicly documented vulnerability classes, the same level of
detail you find in a Microsoft advisory, a CVE description, or an
academic paper.

Using the knowledge in this file to attack a system you do not own or
do not have explicit written authorisation to test is ILLEGAL in most
jurisdictions. Depending on where you are, that includes — but is not
limited to — the Computer Fraud and Abuse Act (US), the Computer
Misuse Act (UK), the Cybercrime Convention (EU), and equivalent
legislation in most other countries.

Authorised uses of this material:

    * Testing on a system you personally own.
    * Testing on a system your employer owns, with written permission
      from the party responsible for that system.
    * Working within a bug bounty programme against targets listed in
      its published scope.
    * Classroom instruction, academic research, or security training.
    * Reviewing your own codebase for the patterns described here.

Unauthorised uses include, without exception:

    * Testing against a system you do not own and do not have written
      permission to test.
    * Retaining a vulnerability for later use against a target.
    * Selling access to an unpatched vulnerability to parties who will
      not disclose it to the vendor.
    * Using this material to build a weapon against a specific target
      regardless of the target.

If you cannot state clearly which of the authorised categories above
applies to your use of this material, stop and obtain authorisation
before proceeding. "I was just curious" is not a legal defence.

================================================================================
"""


# =============================================================================
# Vulnerability class catalogue
# =============================================================================
#
# Each entry contains:
#   name           short label
#   cwe            CWE identifier for the class
#   severity       typical severity when the bug is present
#   summary        what the class is, in one paragraph
#   how_it_occurs  how developers introduce it
#   how_abused     at the conceptual level, what an attacker gains. No
#                  step-by-step. Reads like a CVE description.
#   mitigations    what to do to prevent or contain it
#   detection      what to look for in code review or in a crash dump
#   references     public, educational sources
#
# =============================================================================

_CATALOGUE = {

    # -------------------------------------------------------------------------
    "pool_overflow": {
        "name": "Kernel Pool Buffer Overflow",
        "cwe": "CWE-120 (classic) / CWE-787 (out-of-bounds write)",
        "severity": "Critical",
        "summary": (
            "A driver allocates a block of kernel pool memory and then "
            "copies user-controlled data into it without validating that "
            "the data fits. The write extends past the end of the "
            "allocation and corrupts whatever the pool manager placed "
            "next to it. Because kernel pool allocations are adjacent to "
            "each other by design, the corrupted memory is almost always "
            "some other kernel object — an object header, a linked list "
            "pointer, or a function pointer table."
        ),
        "how_it_occurs": (
            "The pattern is always the same shape: a size field is taken "
            "from the input buffer, a pool allocation is made using that "
            "size, and then a different (usually larger) amount of data is "
            "copied into it. This happens when the size field and the "
            "actual data length are checked independently, or when the "
            "check is done on the wrong field, or when an arithmetic "
            "operation on the size (multiply, add header, round up) "
            "overflows and produces a small allocation for a large copy. "
            "In kernel code the usual culprits are ExAllocatePoolWithTag, "
            "ExAllocatePool2, or a lookaside list, followed by RtlCopyMemory, "
            "memcpy, or a manual loop."
        ),
        "how_abused": (
            "At the conceptual level, an out-of-bounds write in kernel "
            "pool gives an attacker control over adjacent kernel memory. "
            "What they do with that control depends on what was adjacent. "
            "Pool allocations in Windows are organised into bins by size, "
            "so a well-chosen allocation size can place the vulnerable "
            "buffer next to a specific type of target object. By "
            "corrupting a pointer inside that object, an attacker can "
            "influence a subsequent kernel operation. Public advisories "
            "for this class typically describe the outcome as 'elevation "
            "of privilege' because the ultimate goal is running code at "
            "SYSTEM. The mechanics of that final step — which object to "
            "target, what value to write, how to trigger the corrupted "
            "pointer — are exactly what advisories do not describe."
        ),
        "mitigations": [
            "Validate the size field against the actual data length and "
            "against a hard maximum before allocating anything. Both "
            "checks are required; either alone is insufficient.",
            "Use safe copy functions: RtlCopyMemory with an explicit size "
            "argument, or memcpy_s / RtlCopyMemoryNonTemporal with the "
            "destination size known.",
            "Probe the user buffer with ProbeForRead before touching it, "
            "and wrap the access in __try / __except. A userland pointer "
            "can be unmapped between the probe and the access (a TOCTOU "
            "race), so the exception handler is not optional.",
            "Allocate with a tag. Pool tagging makes corruptions visible "
            "in a crash dump because the tag next to the corrupted "
            "allocation tells you who owned the neighbours.",
            "Prefer ExAllocatePool2 over the legacy ExAllocatePoolWithTag. "
            "The newer API zeroes memory by default and enforces safer "
            "defaults.",
            "Run Driver Verifier with the Special Pool option during "
            "testing. Special Pool puts the allocation at the end of a "
            "page so any overflow immediately hits an unmapped page and "
            "the crash points directly at the bug instead of at the "
            "victim object."
        ],
        "detection": (
            "In a crash dump, pool overflows usually surface as "
            "BAD_POOL_HEADER (0x19), BAD_POOL_CALLER (0xC2), or "
            "KERNEL_SECURITY_CHECK_FAILURE (0x139). The stack trace at the "
            "point of the crash is often in a completely different driver "
            "from the one that has the bug, because the corruption is "
            "detected when someone else touches the damaged structure. "
            "The tag next to the corrupted block, visible with "
            "!pool in WinDbg, points at the vulnerable allocation. In "
            "code review, look for any pool allocation whose size is "
            "derived from an input field and any subsequent copy whose "
            "length comes from a different input field."
        ),
        "references": [
            "Microsoft Docs: 'ExAllocatePool2' and 'Pool Overflows'",
            "CVE-2021-1732 (Win32k) — a public example of the class",
            "CVE-2020-17087 (cng.sys) — public writeup by Project Zero",
        ],
    },

    # -------------------------------------------------------------------------
    "method_neither": {
        "name": "METHOD_NEITHER Pointer Trust",
        "cwe": "CWE-822 (untrusted pointer dereference) / CWE-781 (improper "
               "address validation)",
        "severity": "High",
        "summary": (
            "Windows drivers handle IOCTL requests in one of four buffering "
            "modes: BUFFERED, IN_DIRECT, OUT_DIRECT, and NEITHER. The first "
            "three have the I/O manager translate userland addresses into "
            "kernel-safe ones. METHOD_NEITHER does not. When a driver picks "
            "METHOD_NEITHER and then dereferences the pointer fields "
            "directly, it is trusting an address that came from userland "
            "without any validation. The consequences range from a crash "
            "on a bad pointer up to arbitrary kernel read/write if the "
            "attacker supplies a pointer into kernel memory."
        ),
        "how_it_occurs": (
            "METHOD_NEITHER is rarely the right choice. Drivers use it "
            "either because they were ported from a version that predated "
            "the buffered modes, or because the developer wanted to avoid "
            "a copy and didn't realise that the pointer they receive in "
            "the IRP's UserBuffer and SystemBuffer fields is a raw user "
            "address. The bug is present the moment the driver does "
            "'typed_ptr = (SomeStruct*)irp->UserBuffer;' and then reads or "
            "writes through it without calling ProbeForRead, "
            "ProbeForWrite, or wrapping the access in __try / __except."
        ),
        "how_abused": (
            "Conceptually, if a driver will read from any pointer the "
            "caller supplies, and will then hand the value back through "
            "the output buffer, the driver has become an information-"
            "disclosure primitive. If the driver will also write through "
            "a caller-supplied pointer, the primitive becomes arbitrary "
            "kernel write. The pair is enough to build a privilege "
            "escalation, because reading and writing kernel memory lets "
            "an attacker find the token of the calling process and "
            "modify its privilege bits. The specific structures and "
            "offsets involved are version-specific and are exactly the "
            "part that public advisories leave out."
        ),
        "mitigations": [
            "Do not use METHOD_NEITHER unless you have a very specific "
            "reason and you understand the tradeoffs. In almost all "
            "cases, METHOD_BUFFERED is the correct choice.",
            "If you must use METHOD_NEITHER, wrap every user pointer "
            "access in ProbeForRead / ProbeForWrite followed by an "
            "__try / __except block. The probe checks that the entire "
            "range lies in user address space; the exception handler "
            "covers the race where the range is unmapped between the "
            "probe and the access.",
            "Never cast a user pointer to a typed pointer and then "
            "dereference it. Read the fields into local variables "
            "using RtlCopyMemory from within the guarded block.",
            "When writing output, copy to a local kernel buffer first "
            "and then copy from the kernel buffer to the user pointer "
            "in a second guarded block. Never write directly to a user "
            "pointer from kernel code.",
            "Validate that the lengths in the request match the buffer "
            "contents. A user-controlled length that is larger than "
            "the buffer it describes causes the probe to succeed on a "
            "range that includes memory the caller didn't intend to "
            "expose."
        ],
        "detection": (
            "In code review, search for IOCTL definitions whose "
            "buffering method is METHOD_NEITHER. For each one, check "
            "that every access to UserBuffer, Type3InputBuffer, or "
            "SystemBuffer is preceded by a probe and enclosed in a "
            "guard. At runtime, Driver Verifier's 'Force IRQL checking' "
            "and 'Pool tracking' options are not sufficient for this "
            "class; the reliable test is manual review plus fuzzing "
            "with pointer arguments that point to unusual addresses "
            "(0, 1, kernel ranges, unmapped pages)."
        ),
        "references": [
            "Microsoft Docs: 'Buffer Descriptions for I/O Control Codes'",
            "Microsoft Docs: 'ProbeForRead' and 'ProbeForWrite'",
            "CVE-2023-28252 (clfs.sys) — a public example of the wider "
            "class of missing validation",
        ],
    },

    # -------------------------------------------------------------------------
    "use_after_free": {
        "name": "Use-After-Free",
        "cwe": "CWE-416",
        "severity": "High",
        "summary": (
            "A kernel object is freed but a reference to it remains live "
            "somewhere — in a list, in a table, in a callback registration, "
            "or on another thread that has not yet released its own "
            "reference. When code later follows that stale reference, it "
            "is operating on memory that no longer belongs to it. If the "
            "freed block has been reallocated to serve some other purpose, "
            "the stale reference now points at an unrelated object and "
            "reads or writes it as though it were the original."
        ),
        "how_it_occurs": (
            "The three common shapes are: (1) a reference count that is "
            "decremented twice so the object is freed while a legitimate "
            "user still holds it; (2) a race where two threads each look "
            "up the same object, one frees it, and the other uses the "
            "pointer it fetched before the free; (3) an error path that "
            "frees an object but forgets to NULL a pointer in a global "
            "structure or remove it from a list, so a later lookup "
            "returns the stale entry."
        ),
        "how_abused": (
            "UAF in the kernel is highly exploitable because the attacker "
            "controls the timing of the free and can often control what "
            "reallocates the freed block. If they can arrange for a "
            "different kernel object of a known type to occupy the same "
            "memory, and the stale reference is used as a write, they "
            "write into that object at whatever offset the original code "
            "wrote at. Object types are chosen so the offset lands on a "
            "pointer the attacker can influence later. Modern Windows "
            "adds mitigations (Segment Heap, pool quarantining, delayed "
            "frees) that make this harder, but not impossible."
        ),
        "mitigations": [
            "Use reference counts correctly. Every reference acquisition "
            "must be paired with exactly one release. The rule is: "
            "acquire a reference the moment you store a pointer, release "
            "it the moment you stop being able to use it.",
            "Use the ObReferenceObject / ObDereferenceObject family for "
            "kernel objects, or a private refcount with "
            "InterlockedIncrement / InterlockedDecrement.",
            "Never use a pointer to an object you don't hold a reference "
            "to. Lookups in a list must acquire a reference before "
            "releasing the list lock.",
            "NULL out every pointer after the corresponding free or "
            "remove from list. Do it in the free function, not at the "
            "call site, so it cannot be forgotten.",
            "For callbacks, unregister before freeing. A registered "
            "callback that fires after the object is freed is a UAF by "
            "construction.",
            "Enable Driver Verifier with 'Pool tracking' during testing. "
            "It catches writes to freed memory by marking freed pages "
            "as no-access and crashing on any touch."
        ],
        "detection": (
            "In a dump, UAF surfaces as PAGE_FAULT_IN_NONPAGED_AREA (0x50) "
            "with an address inside a freed pool block, or as "
            "BAD_POOL_CALLER (0xC2) with a subcode indicating a freed "
            "allocation was referenced. The tag on the freed block "
            "identifies the type of object. WinDbg's !analyze -v often "
            "shows 'freed pool' in the analysis. In code review, look "
            "for any pointer field in a structure that is not guarded "
            "by a reference count, and any list operation where an "
            "entry is used after the lock is released."
        ),
        "references": [
            "Microsoft Docs: 'Driver Verifier' and 'Pool Tracking'",
            "CVE-2020-0986 (win32k) — public example of the class",
            "CVE-2022-21882 (win32k) — public example with a writeup",
        ],
    },

    # -------------------------------------------------------------------------
    "race_condition": {
        "name": "Race Condition / TOCTOU",
        "cwe": "CWE-362 (race) / CWE-367 (TOCTOU)",
        "severity": "Medium to High",
        "summary": (
            "Two threads access the same state concurrently without "
            "synchronisation, and the outcome depends on which one runs "
            "first. In kernel code this almost always takes the form of a "
            "Time-Of-Check-To-Time-Of-Use: a value or pointer is validated "
            "at one point, then used at a later point, and the state was "
            "changed in between. What looked safe at the check is unsafe "
            "at the use."
        ),
        "how_it_occurs": (
            "Kernel code runs concurrently by design — multiple CPUs, "
            "DPCs, APCs, and preemption all run at once. Any global or "
            "shared structure touched by more than one of these contexts "
            "needs locking. The bug appears when the developer assumes "
            "'this will run to completion' or 'the check is close enough "
            "to the use that nothing can change.' Common sources are "
            "missing spinlocks around a read-modify-write of a shared "
            "field, IRQL assumptions that don't hold on all paths, and "
            "validation of a user pointer that is then dereferenced "
            "without holding the mapping stable."
        ),
        "how_abused": (
            "The attacker runs two threads and arranges for the check to "
            "pass on one while the other changes the state the check was "
            "against. The window is often microseconds, but on a modern "
            "system with many cores the attacker can simply loop the "
            "attempt. The outcomes range from information disclosure "
            "(read the wrong object) to corruption (write to a stale "
            "pointer) to privilege escalation if the race lets them "
            "reach a code path that a proper check would have blocked."
        ),
        "mitigations": [
            "Identify every shared structure touched by more than one "
            "context. Document the lock that protects it and the IRQL "
            "at which it may be touched. Do not release the lock "
            "between a check and the corresponding use.",
            "Prefer atomic operations (InterlockedIncrement, "
            "InterlockedCompareExchange, etc.) for simple counters and "
            "flags. A lock is overkill when a single atomic primitive "
            "will do.",
            "For user pointers, copy the data into kernel memory in a "
            "single guarded read. Do not validate and then use — "
            "validate the copy, use the copy.",
            "Use Kernel-Mode Driver Framework (KMDF) or User-Mode "
            "Driver Framework (UMDF) if you can. They provide locking "
            "primitives with documented semantics and default to safer "
            "behaviour than raw WDM.",
            "Static analysers that understand concurrency (Microsoft's "
            "SDV, Coverity, CodeQL) catch a meaningful fraction of "
            "these in code review."
        ],
        "detection": (
            "Race conditions rarely leave a clear signature in a dump. "
            "The stack trace at a crash is often a victim, not the "
            "cause. In code review, the pattern to look for is a "
            "shared field read at one site and written at another "
            "without a lock visible in either path. Fuzzing with "
            "concurrent requests on the same driver handle stresses "
            "the paths and surfaces the ones that need locks."
        ),
        "references": [
            "Microsoft Docs: 'Windows Kernel-Mode Synchronization'",
            "Microsoft Docs: 'Locking and Synchronization' (KMDF)",
            "The 'DETOURS' series and various Kernel-Mode race case "
            "studies in public CTF writeups",
        ],
    },

    # -------------------------------------------------------------------------
    "irql_violation": {
        "name": "IRQL Violation",
        "cwe": "CWE-617 (reachable assertion) in effect; not a CWE per se",
        "severity": "High",
        "summary": (
            "Windows assigns an Interrupt Request Level (IRQL) to the "
            "current context. Lower is more permissive: at PASSIVE_LEVEL "
            "you can page-fault, wait, and acquire most locks. At "
            "DISPATCH_LEVEL the paging file is off-limits and only "
            "non-paged memory is accessible. At DIRQL, higher still, "
            "almost nothing is safe. Touching paged memory, taking a "
            "mutex, or waiting at raised IRQL triggers an immediate "
            "bugcheck. The bug is not the crash itself — the crash is a "
            "safety net — the bug is whatever code path led the driver "
            "to run privileged operations at an IRQL where they are "
            "not legal."
        ),
        "how_it_occurs": (
            "The driver is called at DISPATCH_LEVEL from a DPC or a "
            "completion routine and then calls a function that expects "
            "PASSIVE_LEVEL. Or it holds a spinlock (which raises IRQL "
            "to DISPATCH_LEVEL) and then performs an operation that "
            "needs to wait. Or it dereferences a pointer to pagable "
            "memory on a path where pagability wasn't checked. The "
            "common thread is that the developer was thinking about "
            "what to do, not about what context the code runs in."
        ),
        "how_abused": (
            "This is not usually an exploitation primitive by itself. "
            "Its security relevance is that it often appears alongside "
            "a real bug — the IRQL violation is what fires when the "
            "real bug causes an unexpected code path. It's also a "
            "reliable DoS on any driver that has one, because the "
            "attacker just has to reach the violating path. In rare "
            "cases it can be combined with a timing primitive for more "
            "serious impact."
        ),
        "mitigations": [
            "Annotate functions with the IRQL they may be called at. "
            "Microsoft's SAL annotations (_IRQL_requires_, "
            "_IRQL_requires_max_, _IRQL_requires_min_, and their "
            "siblings) make the constraint explicit and let Static "
            "Driver Verifier (SDV) check it.",
            "Never call a function that waits (KeWaitForSingleObject, "
            "KeWaitForMultipleObjects, any mutex acquisition) while "
            "holding a spinlock or at DISPATCH_LEVEL.",
            "Never touch pagable memory at DISPATCH_LEVEL. If a "
            "structure must be reachable from a DPC, put it in "
            "non-paged pool.",
            "Use KeAcquireSpinLockRaiseToDpc only when you actually "
            "need the IRQL raise. Use KeAcquireSpinLockAtDpcLevel "
            "when you're already at DISPATCH_LEVEL to avoid "
            "redundant work.",
            "Run Driver Verifier with the 'Force IRQL checking' "
            "option during testing. It makes paged memory "
            "inaccessible at raised IRQL even if the memory happens "
            "to be resident, so violations that would ordinarily be "
            "masked by a lucky page hit still crash."
        ],
        "detection": (
            "IRQL violations always bugcheck. The codes you'll see are "
            "IRQL_NOT_LESS_OR_EQUAL (0xA), "
            "DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1), and "
            "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY (0xFC) in some "
            "cases. The first two arguments of 0xA and 0xD1 tell you "
            "the address that was touched and the IRQL at the time. "
            "The stack trace shows the offending driver directly. In "
            "code review, look at every function called from a DPC, a "
            "completion routine, or under a spinlock, and check the "
            "IRQL requirements of everything it calls."
        ),
        "references": [
            "Microsoft Docs: 'Managing Hardware Priorities' (IRQL)",
            "Microsoft Docs: 'SAL Annotations for IRQL'",
            "Driver Verifier documentation on 'Force IRQL checking'",
        ],
    },

    # -------------------------------------------------------------------------
    "arbitrary_write": {
        "name": "Arbitrary Kernel Write",
        "cwe": "CWE-787",
        "severity": "Critical",
        "summary": (
            "A driver provides the caller with the ability to write an "
            "attacker-chosen value to an attacker-chosen kernel address. "
            "In practice it is rarely an explicit feature — it's the "
            "consequence of another bug (a pool overflow, an unvalidated "
            "pointer, a UAF) that happens to give write access to an "
            "address the attacker controls. Once a driver provides this, "
            "the driver is effectively an elevation-of-privilege "
            "primitive for any caller who can reach it."
        ),
        "how_it_occurs": (
            "The driver trusts a pointer that came from userland, or it "
            "writes at an offset derived from a user-supplied value, or "
            "it operates on a kernel object that a previous bug caused "
            "to point at a location the attacker chose. The write is "
            "often a single field — a length, a flag, a pointer — and "
            "the impact comes from what that field controls downstream."
        ),
        "how_abused": (
            "With an arbitrary write, the attacker changes something "
            "the kernel will act on. The classic target is the token of "
            "the calling process: modify the privilege flags in that "
            "structure and the process is now running with elevated "
            "rights. Other targets include callback tables, driver "
            "dispatch pointers, and security descriptors. The specific "
            "offsets and structure layouts are what change between "
            "Windows versions and are exactly the part that public "
            "advisories do not cover in detail."
        ),
        "mitigations": [
            "The mitigations are the same as for the underlying bugs. "
            "Arbitrary write is a symptom, not a class in its own "
            "right. Prevent it by not having pool overflows, "
            "unvalidated pointers, or UAFs.",
            "Enable kernel mitigations that raise the cost of "
            "arbitrary write: HVCI (Hypervisor-protected Code "
            "Integrity), Kernel Data Protection (KDP), and Control "
            "Flow Guard for kernel modules. These do not make the "
            "vulnerability go away; they make it much harder to "
            "convert a write into code execution.",
            "Use KASLR-adjacent mitigations that are default on "
            "modern Windows. They do not stop the write, but they "
            "deny the attacker the fixed addresses that would make "
            "the write trivially useful."
        ],
        "detection": (
            "There is no single bugcheck for this. It shows up as "
            "whatever corruption resulted from the write, in "
            "whichever code path first touched the corrupted data. "
            "Post-exploitation detection tools look for the "
            "signature of the write itself — unusual writes to "
            "kernel structures — rather than for the fault that "
            "follows."
        ),
        "references": [
            "Microsoft Docs: 'Virtualization-based Security' and HVCI",
            "Microsoft Docs: 'Kernel Data Protection'",
            "Various Project Zero writeups on the class",
        ],
    },

    # -------------------------------------------------------------------------
    "signature_bypass": {
        "name": "Driver Signature Enforcement Bypass",
        "cwe": "CWE-347 (improper verification of cryptographic signature)",
        "severity": "Critical",
        "summary": (
            "Windows refuses to load a kernel driver whose signature is "
            "missing or invalid, unless the system was booted with "
            "Driver Signature Enforcement (DSE) disabled via the F8 boot "
            "menu or the equivalent bcdedit flag. A bypass vulnerability "
            "lets an attacker load an unsigned driver on a normally "
            "booted system. Once arbitrary unsigned code is running in "
            "the kernel, every other mitigation is irrelevant because "
            "the attacker can simply remove them."
        ),
        "how_it_occurs": (
            "Historically the bug has been in the code path that "
            "handles the boot policy check — a value that is read, "
            "checked, and then re-read from a location the attacker "
            "can change in between, or a flag that is trusted from a "
            "region of memory the attacker can modify. The specific "
            "implementations change between Windows versions and most "
            "known bypasses have been patched."
        ),
        "how_abused": (
            "The attacker gains the ability to load any driver they "
            "want, signed or not. With that, they can install a "
            "malicious driver that disables other protections, "
            "patches kernel structures directly, or runs persistence "
            "at the highest privilege level. It is the highest-value "
            "target in the kernel-security space because it removes "
            "the load-time filter that everything else depends on."
        ),
        "mitigations": [
            "Enable Secure Boot. Secure Boot shifts the trust anchor "
            "down to the firmware, so the code that would need to be "
            "patched to bypass DSE is itself verified before it runs.",
            "Enable HVCI. With HVCI, the memory that holds the code "
            "integrity policy is protected by the hypervisor, and a "
            "driver running in the guest cannot modify it.",
            "Keep the system patched. Every known DSE bypass has a "
            "corresponding patch; the reason they stay relevant is "
            "that unpatched systems still exist.",
            "For organisations, use Windows Defender Application "
            "Control or a similar WDAC policy to enforce a tighter "
            "allowlist than the default driver signing rules."
        ],
        "detection": (
            "Attempts to bypass DSE often leave traces in the boot "
            "policy registry keys, the Code Integrity event log "
            "(Microsoft-Windows-CodeIntegrity/Operational), or the "
            "presence of an unsigned driver in memory that does not "
            "have a matching file on disk. Post-exploitation "
            "detection is usually based on comparing the loaded "
            "driver list against the set of signed binaries that "
            "should be present."
        ),
        "references": [
            "Microsoft Docs: 'Driver signing policy' and 'Secure Boot'",
            "Microsoft Docs: 'Hypervisor-protected Code Integrity'",
            "Microsoft Docs: 'Code Integrity event log'",
        ],
    },

}


# =============================================================================
# KnowledgeBase
# =============================================================================
class KnowledgeBase:
    """
    Read-only reference. Get a class by key, list all keys, format any
    entry as text for display in a terminal or report.
    """

    def __init__(self):
        self._catalogue = _CATALOGUE

    # ------------------------------------------------------------------
    def keys(self):
        return sorted(self._catalogue.keys())

    def get(self, key):
        return self._catalogue.get(key)

    def search(self, term):
        """Return the keys whose name, summary, or mitigations mention
        `term` (case-insensitive)."""
        term = term.lower()
        hits = []
        for key, entry in self._catalogue.items():
            blob = " ".join([
                entry.get("name", ""),
                entry.get("summary", ""),
                " ".join(entry.get("mitigations", [])),
                " ".join(entry.get("references", [])),
            ]).lower()
            if term in blob:
                hits.append(key)
        return hits

    # ------------------------------------------------------------------
    def format(self, key, width=76):
        entry = self._catalogue.get(key)
        if entry is None:
            return f"[knowledge] unknown entry: {key}"

        def _wrap(text, indent="  "):
            out = []
            line = indent
            for word in text.split():
                if len(line) + len(word) + 1 > width:
                    out.append(line.rstrip())
                    line = indent + word + " "
                else:
                    line += word + " "
            if line.strip():
                out.append(line.rstrip())
            return "\n".join(out)

        lines = []
        lines.append("=" * width)
        lines.append(entry["name"])
        lines.append("=" * width)
        lines.append(f"CWE:       {entry['cwe']}")
        lines.append(f"Severity:  {entry['severity']}")
        lines.append("")
        lines.append("SUMMARY")
        lines.append(_wrap(entry["summary"]))
        lines.append("")
        lines.append("HOW IT OCCURS")
        lines.append(_wrap(entry["how_it_occurs"]))
        lines.append("")
        lines.append("HOW IT IS ABUSED (CONCEPTUAL)")
        lines.append(_wrap(entry["how_abused"]))
        lines.append("")
        lines.append("MITIGATIONS")
        for m in entry["mitigations"]:
            lines.append(_wrap("- " + m))
            lines.append("")
        lines.append("DETECTION")
        lines.append(_wrap(entry["detection"]))
        lines.append("")
        lines.append("REFERENCES")
        for r in entry["references"]:
            lines.append(_wrap("- " + r))
        lines.append("=" * width)
        return "\n".join(lines)

    def format_all(self):
        parts = [DISCLAIMER]
        for key in self.keys():
            parts.append(self.format(key))
            parts.append("")
        return "\n".join(parts)
