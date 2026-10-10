"""
Fuzzer/report.py

Developer-facing fuzz report.

The report is written for the person who owns the driver or program
under test. It states what was tested, what happened, and what to do
next. It contains no exploitation guidance — that's out of scope for a
testing tool.

Two producers:

    build_report(target, stats, crashes, minidump_paths, phases)
        For IOCTL / driver fuzzing and syscall fuzzing.

    build_file_report(target, stats, phases=None)
        For file-format fuzzing. Reads a FileFuzzer stats dict.

Both return a plain string suitable for printing to a terminal or
writing to disk.
"""

from datetime import datetime

from . import bugcheck


# ===========================================================================
# Driver / kernel report
# ===========================================================================
def build_report(target, stats, crashes, minidump_paths, phases=None):
    lines = []
    lines.append("=" * 72)
    lines.append("Kernel Fuzz Report")
    lines.append(f"Target: {target}")
    lines.append("=" * 72)
    lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")

    # --- what was done ------------------------------------------------
    lines.append("WHAT WAS DONE")
    lines.append("-" * 72)
    lines.append(f"  attempts:            {stats.get('attempts', 0)}")
    lines.append(f"  successful calls:    {stats.get('success', 0)}")
    lines.append(f"  normal errors:       {stats.get('normal_errors', 0)}")
    lines.append(f"  unusual errors:      {stats.get('unusual_errors', 0)}")
    lines.append(f"  userland exceptions: {stats.get('userland_exceptions', 0)}")
    lines.append(f"  unusual NTSTATUS:    {stats.get('unexpected_status', 0)}")
    lines.append(f"  elapsed seconds:     {stats.get('elapsed', 0.0):.1f}")
    if phases:
        lines.append(f"  phases run:          {', '.join(phases)}")
    lines.append("")

    # --- unusual error samples ---------------------------------------
    samples = stats.get("unusual_samples") or []
    if samples:
        lines.append("UNUSUAL ERROR SAMPLES (first 20)")
        lines.append("-" * 72)
        for s in samples[:20]:
            ioctl = s.get("ioctl", "?")
            in_size = s.get("in_size", "?")
            out_size = s.get("out_size", "?")
            err = s.get("error", "?")
            lines.append(
                f"  ioctl={ioctl}  in={in_size}  out={out_size}  err={err}")
        if len(samples) > 20:
            lines.append(f"  ... and {len(samples) - 20} more")
        lines.append("")

    # --- crashes ------------------------------------------------------
    if not crashes:
        lines.append("CRASHES")
        lines.append("-" * 72)
        lines.append("  No bugchecks were triggered by this run.")
        lines.append("  This does not mean the driver is bug-free. It means")
        lines.append("  this input set did not exercise a crashing path.")
        lines.append("  See the 'next steps' section below.")
        lines.append("")
    else:
        lines.append(f"CRASHES: {len(crashes)}")
        lines.append("-" * 72)
        for i, c in enumerate(crashes, 1):
            code = c.get("bugcheck_code")
            if code is None:
                code = c.get("code")
            info = bugcheck.classify(code) if code is not None else {
                "code": 0,
                "name": "UNKNOWN",
                "category": "other",
                "meaning": "No parseable bugcheck code",
            }
            sev = bugcheck.severity(info["category"])

            lines.append("")
            lines.append(f"  #{i}  {info['name']}")
            lines.append(f"       bugcheck code: {info['code']:#010x}")
            lines.append(f"       severity:      {sev}")
            lines.append(f"       category:      {info['category']}")
            lines.append(f"       meaning:       {info['meaning']}")
            if c.get("ioctl"):
                lines.append(f"       ioctl:         {c['ioctl']}")
            if c.get("input_size") is not None:
                lines.append(f"       input size:    {c['input_size']}")
            if c.get("minidump"):
                lines.append(f"       minidump:      {c['minidump']}")
        lines.append("")

    # --- next steps ---------------------------------------------------
    lines.append("NEXT STEPS FOR THE DEVELOPER")
    lines.append("-" * 72)
    for step in _DEVELOPER_STEPS:
        if step:
            lines.append("  " + step)
        else:
            lines.append("")
    lines.append("")

    lines.append("=" * 72)
    return "\n".join(lines)


_DEVELOPER_STEPS = [
    "Reproduce each crash in a VM using the recorded input.",
    "",
    "Load the minidump in WinDbg with a symbol path set, then run:",
    "    .symfix",
    "    .reload",
    "    !analyze -v",
    "The !analyze output names the faulting driver and function.",
    "",
    "Enable Driver Verifier against the driver before re-running:",
    "    verifier /standard /driver <yourdriver.sys>",
    "The 'Special Pool' and 'Pool Tracking' options convert silent",
    "corruption into an immediate bugcheck, pointing at the bug.",
    "",
    "Review the driver source for the patterns described in the",
    "knowledge base. From the terminal:",
    "    kb list",
    "    kb <class>",
    "",
    "Add every crashing input to a regression corpus. Re-run the",
    "corpus against each build so the bug cannot return.",
]


# ===========================================================================
# File-format fuzzing report
# ===========================================================================
def build_file_report(target, stats, phases=None):
    """
    Report for FileFuzzer runs. `stats` is the dict returned by
    FileFuzzer.run(), containing 'attempts', 'crashes', 'timeouts',
    'elapsed', and 'crash_samples'.
    """
    lines = []
    lines.append("=" * 72)
    lines.append("File Fuzz Report")
    lines.append(f"Target: {target}")
    lines.append("=" * 72)
    lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")

    lines.append("WHAT WAS DONE")
    lines.append("-" * 72)
    lines.append(f"  attempts:        {stats.get('attempts', 0)}")
    lines.append(f"  crashes:         {stats.get('crashes', 0)}")
    lines.append(f"  timeouts:        {stats.get('timeouts', 0)}")
    lines.append(f"  elapsed seconds: {stats.get('elapsed', 0.0):.1f}")
    if phases:
        lines.append(f"  phases run:      {', '.join(phases)}")
    lines.append("")

    crash_samples = stats.get("crash_samples") or []
    if not crash_samples:
        lines.append("CRASHES")
        lines.append("-" * 72)
        lines.append("  No crashes were triggered by this run.")
        lines.append("")
    else:
        lines.append(f"CRASHES: {len(crash_samples)} (showing first "
                     f"{min(len(crash_samples), 20)})")
        lines.append("-" * 72)
        for i, s in enumerate(crash_samples[:20], 1):
            attempt = s.get("attempt", "?")
            size = s.get("size", "?")
            rc = s.get("return_code", "?")
            if isinstance(rc, int) and rc >= 0:
                rc_str = f"{rc:#010x}"
            else:
                rc_str = str(rc)
            lines.append(
                f"  #{i:<3}  attempt={attempt}  size={size}  rc={rc_str}")
        if len(crash_samples) > 20:
            lines.append(f"  ... and {len(crash_samples) - 20} more")
        lines.append("")

    lines.append("NEXT STEPS FOR THE DEVELOPER")
    lines.append("-" * 72)
    for step in _FILE_DEVELOPER_STEPS:
        if step:
            lines.append("  " + step)
        else:
            lines.append("")
    lines.append("")
    lines.append("=" * 72)
    return "\n".join(lines)


_FILE_DEVELOPER_STEPS = [
    "Each crashing input is saved to disk in the fuzzer's temp folder.",
    "Reproduce the crash by running the target directly:",
    "    <target> <crash_file>",
    "",
    "Get a stack trace:",
    "  Windows: attach a debugger (WinDbg, x64dbg, Visual Studio) and",
    "           load the crash file. The debugger stops at the fault.",
    "  POSIX:   run under gdb or lldb, or use `ulimit -c unlimited` and",
    "           examine the core dump.",
    "",
    "Add the crashing input to a regression test corpus and re-run it",
    "against each build so the bug cannot return.",
]
