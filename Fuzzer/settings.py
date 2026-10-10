"""
Runtime settings for a single fuzz session. No config file, no
allowlist. Everything comes from the command line or from the caller.
"""


class FuzzSettings:
    def __init__(self,
                 driver=None,
                 file_target=None,
                 seed_dir=None,
                 ioctl_start=0x00220000,
                 ioctl_end=0x00222000,
                 rate=500,
                 max_attempts=None,
                 phase="all",
                 minidump_dir=r"C:\Windows\Minidump",
                 report_dir="_fuzz_reports",
                 output_dir=None):
        self.driver = driver
        self.file_target = file_target
        self.seed_dir = seed_dir
        self.ioctl_start = ioctl_start
        self.ioctl_end = ioctl_end
        self.rate = rate
        self.max_attempts = max_attempts
        self.phase = phase
        self.minidump_dir = minidump_dir
        self.report_dir = report_dir
        self.output_dir = output_dir

    @property
    def is_file_mode(self):
        return self.file_target is not None
