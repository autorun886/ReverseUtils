"""Small dependency-free AArch64 encoding helpers (little endian)."""
import struct

CONDITIONS = {name: i for i, name in enumerate(
    ('eq', 'ne', 'hs', 'lo', 'mi', 'pl', 'vs', 'vc',
     'hi', 'ls', 'ge', 'lt', 'gt', 'le', 'al', 'nv'))}
CONDITIONS.update(cs=2, cc=3)
NOP = struct.pack('<I', 0xD503201F)


def address(value):
    return int(value, 0) if isinstance(value, str) else int(value)


def branch(src, dst, condition=None):
    delta = dst - src
    bits = 26 if condition is None else 19
    if src % 4 or dst % 4 or not -(1 << (bits + 1)) <= delta < (1 << (bits + 1)):
        raise ValueError('Unaligned or out-of-range branch: %#x -> %#x' % (src, dst))
    imm = (delta // 4) & ((1 << bits) - 1)
    if condition is None:
        word = 0x14000000 | imm
    else:
        cond = CONDITIONS[condition.lower()]
        if cond >= 14:
            raise ValueError('Conditional branches require a condition other than AL/NV')
        word = 0x54000000 | (imm << 5) | cond
    return struct.pack('<I', word)
