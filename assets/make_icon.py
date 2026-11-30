"""Draws assets/icon.ico (a path forking in two). Standard library only."""
import struct, zlib, pathlib

def segment(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return ((px - ax - t * dx) ** 2 + (py - ay - t * dy) ** 2) ** 0.5

def png(n):
    rows = b""
    for y in range(n):
        rows += b"\0"
        for x in range(n):
            u, v = (x + 0.5) / n, (y + 0.5) / n
            edge = lambda d: max(0.0, min(1.0, 0.5 - d * n))
            # rounded square background
            qx, qy = abs(u - 0.5) - 0.26, abs(v - 0.5) - 0.26
            box = (max(qx, 0) ** 2 + max(qy, 0) ** 2) ** 0.5 + min(max(qx, qy), 0) - 0.22
            line = min(segment(u, v, .5, .80, .5, .55), segment(u, v, .5, .55, .27, .30), segment(u, v, .5, .55, .73, .30)) - .055
            dots = min(((u - cx) ** 2 + (v - cy) ** 2) ** 0.5 for cx, cy in ((.27, .30), (.73, .30))) - .10
            ink = edge(min(line, dots))
            bg, fg = (45, 212, 191), (11, 18, 24)
            rows += bytes(round(b + (f - b) * ink) for b, f in zip(bg, fg)) + bytes([round(255 * edge(box))])
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")

images = [(n, png(n)) for n in (16, 24, 32, 48, 256)]
offset, head, body = 6 + 16 * len(images), b"", b""
for n, data in images:
    head += struct.pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(data), offset + len(body))
    body += data
pathlib.Path(__file__).with_name("icon.ico").write_bytes(struct.pack("<HHH", 0, 1, len(images)) + head + body)
