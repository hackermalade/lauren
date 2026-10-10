# Lauren

A reverse engineering and security testing workbench for Windows.

**Commercial product. All rights reserved.**
**Currently in development — licensing not yet active.**

---

## What it is

Lauren is a desktop application for reverse engineering, driver
testing, and passive reconnaissance. It bundles a disassembler, a
kernel and file fuzzer, an OSINT pivoting engine, an IP rotation
tool, and an integrated terminal into a single interface.

Built for developers, reverse engineers, and authorized security
researchers working on systems they own or have written permission
to test.

---

## Features

**Disassembler**

- x86 and x64 disassembly with function detection, control flow
  graphs, cross-references, and symbol resolution
- Full PE parsing — decodes code sections at their real virtual
  addresses, skips headers and padding
- Streaming output so large binaries stay responsive
- Z80 architecture support
- Configurable decode backend for verification

**Fuzzer**

- Driver fuzzing — sends malformed IOCTLs, detects and classifies
  kernel bugchecks, produces developer-ready crash reports
- File-format fuzzing — mutates seed files and detects target
  crashes
- Kernel syscall fuzzing — exercises the Windows syscall surface
  with state persistence across reboots
- Automatic `.sys` driver detection and loading

**OSINT**

- Graph-based passive reconnaissance with automatic pivoting across
  DNS, Certificate Transparency, IP, ASN, and HTTP data
- Phone number metadata, image EXIF, username enumeration across
  public profile sites
- Graph export to JSON and GraphViz DOT

**IPHopper**

- Multi-instance Tor rotation with round-robin relays
- Circuit rotation with jitter
- Optional chained Tor layers, HTTPS-only enforcement, and header
  scrubbing

**Terminal**

- Integrated shell with a full command set for file operations,
  text processing, and tool invocation

**Knowledge base**

- Reference documentation for Windows kernel vulnerability classes
  with mitigations and detection guidance

---

## System requirements

- Windows 10 or 11 (64-bit)
- 4 GB RAM minimum, 8 GB recommended
- Administrator privileges for driver loading, raw socket
  operations, and minidump reading

---

## Installation

Lauren ships as a Windows installer.

1. Run `LaurenSetup.exe`.
2. Follow the installer prompts. Default install location:
   `C:\Program Files\Lauren\`
3. Launch Lauren from the Start Menu shortcut or the desktop icon.
4. Accept the elevation prompt on first launch — several features
   require administrator access.

If you skip elevation, Lauren still launches and all non-privileged
features work normally.

To uninstall: Control Panel → Programs → Uninstall a program →
Lauren.

---

## Licensing

**Licensing is not yet active during the development period.**

Once the product reaches release, use will require a licence key.
Keys will be validated on launch and will require an internet
connection on first activation.

Planned tiers at launch:

- **Personal** — single machine, individual use
- **Team** — up to 10 machines, shared within one organisation
- **Enterprise** — unlimited machines, priority support, custom terms

Pricing will be published at release.

For early access, development updates, or to register interest in a
licence:

**Contact:** hackermalademental@gmail.com

---

## Support

For bug reports, feature requests, or technical support:

**Contact:** hackermalademental@gmail.com

Include the version number from the About dialog and any relevant
output from the integrated terminal.

---

## Third-party notice

Lauren includes components licensed under their respective
open-source licences. Full attribution is included in the About
dialog and available on request.

---

## Legal

Lauren is a testing tool for authorized security work. Using it
against systems you do not own or have written permission to test
is illegal in most jurisdictions.

Copyright (c) 2026. All rights reserved. Unauthorized reproduction
or distribution of this software, in whole or in part, is
prohibited.
