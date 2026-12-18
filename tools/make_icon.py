"""Draws res/pager.ico (16-256 px): a little pager with a Wi-Fi screen, D-pad and A/B buttons.
No libraries needed: shapes are sampled 4x4 per pixel and written as PNG-in-ICO."""
import math, struct, sys, zlib, os

BODY = (26, 32, 28); EDGE = (70, 125, 82); LCD = (5, 22, 9); GLOW = (70, 255, 120)
DPAD = (78, 88, 80); ABTN = (40, 180, 72); BBTN = (210, 48, 48)

def rrect(x, y, x0, y0, x1, y1, r):
    cx = min(max(x, x0 + r), x1 - r); cy = min(max(y, y0 + r), y1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r and x0 <= x <= x1 and y0 <= y <= y1

def color(x, y):
    if not rrect(x, y, 0.03, 0.13, 0.97, 0.87, 0.11):
        return None
    c = BODY
    if not rrect(x, y, 0.055, 0.155, 0.945, 0.845, 0.09):
        c = EDGE
    if rrect(x, y, 0.12, 0.21, 0.88, 0.56, 0.03):
        c = LCD
        cx, cy = 0.5, 0.50
        dx, dy = x - cx, y - cy
        d = math.hypot(dx, dy)
        if d <= 0.035:
            c = GLOW
        elif dy < 0 and abs(dx) <= -dy * 1.05:
            for r in (0.10, 0.17, 0.24):
                if abs(d - r) <= 0.022:
                    c = GLOW
    px, py = 0.26, 0.705
    if (abs(x - px) <= 0.1 and abs(y - py) <= 0.036) or (abs(x - px) <= 0.036 and abs(y - py) <= 0.1):
        c = DPAD
    if math.hypot(x - 0.79, y - 0.665) <= 0.062:
        c = ABTN
    if math.hypot(x - 0.645, y - 0.745) <= 0.062:
        c = BBTN
    return c

def render(n):
    ss = 4 if n >= 32 else 6
    rows = []
    for j in range(n):
        row = bytearray([0])
        for i in range(n):
            r = g = b = a = 0
            for sj in range(ss):
                for si in range(ss):
                    col = color((i + (si + 0.5) / ss) / n, (j + (sj + 0.5) / ss) / n)
                    if col:
                        r += col[0]; g += col[1]; b += col[2]; a += 1
            if a:
                row += bytes((r // a, g // a, b // a, 255 * a // (ss * ss)))
            else:
                row += b"\0\0\0\0"
        rows.append(bytes(row))
    raw = b"".join(rows)
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))

def main(out):
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    pngs = [render(s) for s in sizes]
    head = struct.pack("<HHH", 0, 1, len(sizes))
    off = 6 + 16 * len(sizes)
    dirs = b""
    for s, p in zip(sizes, pngs):
        dirs += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(p), off)
        off += len(p)
    with open(out, "wb") as f:
        f.write(head + dirs + b"".join(pngs))
    # a preview for the README
    with open(os.path.splitext(out)[0] + "_256.png", "wb") as f:
        f.write(pngs[-1])

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "res", "pager.ico"))
