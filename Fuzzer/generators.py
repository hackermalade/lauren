"""
Fuzzer/generators.py

Input buffer generation for fuzzing.

All strategies are pure-function generators: they yield bytes, never
execute anything, never allocate RWX, never contain shellcode. The
goal is to stress parsers with unusual sizes and shapes.
"""

import random
import struct


class BufferGenerators:

    def normal(self, size):
        """Uniform random bytes."""
        return bytes(random.randint(0, 255) for _ in range(size))

    def zeros(self, size):
        return b"\x00" * size

    def ones(self, size):
        return b"\xff" * size

    def pattern(self, size):
        """Repeating 0..255. Useful for spotting truncation in a dump."""
        return bytes(i & 0xFF for i in range(size))

    def ascii_pattern(self, size):
        """Printable-ASCII filler with a terminator every 64 bytes."""
        out = bytearray()
        for i in range(size):
            if i % 64 == 63:
                out.append(0)
            else:
                out.append(0x41 + (i % 26))
        return bytes(out)

    def boundary_sizes(self):
        """Sizes that stress edge cases in allocation and copy paths."""
        return [
            0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17,
            31, 32, 33, 63, 64, 65, 127, 128, 129,
            255, 256, 257, 511, 512, 513,
            1023, 1024, 1025, 2047, 2048, 2049,
            4095, 4096, 4097, 8191, 8192, 8193,
            0x3FFF, 0x4000, 0x4001,
            0x7FFF, 0x8000, 0x8001,
            0xFFFF, 0x10000, 0x10001,
            0x1FFFF, 0x20000,
            0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
        ]

    def mutate(self, base, intensity=8):
        """Byte-level mutation of a seed buffer."""
        data = bytearray(base)
        if not data:
            return bytes(data)
        for _ in range(random.randint(1, intensity)):
            op = random.choice(["flip", "swap", "insert", "delete",
                                "arith", "interesting"])
            if op == "flip":
                pos = random.randint(0, len(data) - 1)
                data[pos] ^= 1 << random.randint(0, 7)
            elif op == "swap" and len(data) > 1:
                a = random.randint(0, len(data) - 1)
                b = random.randint(0, len(data) - 1)
                data[a], data[b] = data[b], data[a]
            elif op == "insert" and len(data) < 65536:
                pos = random.randint(0, len(data))
                data.insert(pos, random.randint(0, 255))
            elif op == "delete" and len(data) > 1:
                pos = random.randint(0, len(data) - 1)
                del data[pos]
            elif op == "arith":
                pos = random.randint(0, len(data) - 1)
                delta = random.choice([-128, -64, -16, -1, 1, 16, 64, 128])
                data[pos] = (data[pos] + delta) & 0xFF
            elif op == "interesting":
                pos = random.randint(0, max(0, len(data) - 4))
                interesting = random.choice([
                    0x00000000, 0x00000001, 0x00000002, 0x00000007,
                    0x00000008, 0x0000000F, 0x00000010, 0x0000007F,
                    0x00000080, 0x000000FF, 0x00000100, 0x000007FF,
                    0x00000800, 0x00000FFF, 0x00001000, 0x00007FFF,
                    0x00008000, 0x0000FFFF, 0x00010000, 0x7FFFFFFF,
                    0x80000000, 0xFFFFFFFF,
                ])
                packed = struct.pack("<I", interesting)
                data[pos:pos + min(4, len(data) - pos)] = packed[:min(4, len(data) - pos)]
        return bytes(data)

    def with_length_header(self, stated_length, payload):
        """{u32 length, bytes...}. Varies length independently of payload."""
        return struct.pack("<I", stated_length) + payload

    def with_pointer_field(self, pointer_value, tail=b""):
        """
        {u64 pointer, tail...}. The pointer is a *value* placed in the
        buffer. The driver decides what to do with it. Nothing is
        mapped at those addresses.
        """
        return struct.pack("<Q", pointer_value) + tail

    def with_two_u32(self, a, b):
        return struct.pack("<II", a, b)

    def with_mixed_ints(self):
        """A buffer with a mix of small and extreme integers at 4-byte
        alignment. Useful for structs with multiple length fields."""
        values = [
            0, 1, 2, 0x10, 0x100, 0x1000, 0x10000,
            0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
        ]
        out = bytearray()
        for _ in range(16):
            out += struct.pack("<I", random.choice(values))
        return bytes(out)
