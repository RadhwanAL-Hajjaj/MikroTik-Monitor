"""Draw the MikroTik Monitor app icon (pulse line on a dark tile) and save it as app.ico.

Pure standard library: rasterizes with 4x supersampling and writes PNG-compressed
ICO entries (16-256 px). Run once before building; build.ps1 does this for you.
"""
import math
import struct
import sys
import zlib

TILE = (0x18, 0x21, 0x2B)
LINE = (0x3C, 0xCB, 0x9F)
# Pulse polyline on a 32-unit grid (same shape as the in-app logo).
POINTS = [(7, 20), (11, 20), (14, 11), (18, 24), (21, 16), (25, 16)]
STROKE = 2.6
RADIUS = 8


def dist_to_segment(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def inside_rounded(x, y):
    cx = min(max(x, RADIUS), 32 - RADIUS)
    cy = min(max(y, RADIUS), 32 - RADIUS)
    return math.hypot(x - cx, y - cy) <= RADIUS


def render(size: int) -> bytes:
    ss = 4
    rows = []
    for py in range(size):
        row = bytearray([0])  # PNG filter type 0
        for px in range(size):
            acc = [0.0, 0.0, 0.0, 0.0]
            for sy in range(ss):
                for sx in range(ss):
                    x = (px + (sx + 0.5) / ss) * 32 / size
                    y = (py + (sy + 0.5) / ss) * 32 / size
                    if not inside_rounded(x, y):
                        continue
                    d = min(dist_to_segment(x, y, *POINTS[i], *POINTS[i + 1]) for i in range(len(POINTS) - 1))
                    c = LINE if d <= STROKE / 2 else TILE
                    acc[0] += c[0]
                    acc[1] += c[1]
                    acc[2] += c[2]
                    acc[3] += 255
            n = ss * ss
            a = acc[3] / n
            if a:
                row += bytes((int(acc[0] / (acc[3] / 255)), int(acc[1] / (acc[3] / 255)),
                              int(acc[2] / (acc[3] / 255)), int(a)))
            else:
                row += b"\0\0\0\0"
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def write_ico(path: str, sizes=(16, 24, 32, 48, 64, 128, 256)) -> None:
    images = [render(s) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = b""
    for s, img in zip(sizes, images):
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(img), offset)
        offset += len(img)
    with open(path, "wb") as fh:
        fh.write(header + entries + b"".join(images))


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "app.ico"
    write_ico(out)
    print(f"Wrote {out}")
