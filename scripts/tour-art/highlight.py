"""Paint the glass highlight onto the render: a soft crescent of window light
inside the upper-left of the rim, plus a faint sheen across the lens."""
import json, sys
import numpy as np
from PIL import Image, ImageFilter
src, meta, out = sys.argv[1], sys.argv[2], sys.argv[3]
im = Image.open(src).convert("RGBA"); m = json.load(open(meta))
W = im.width; s = W / m["size"]
cx, cy, rx, ry = m["cx"]*s, m["cy"]*s, m["r"]*s, m["ry"]*s
yy, xx = np.mgrid[0:W, 0:W].astype(np.float32)
u = (xx - cx) / rx; v = (yy - cy) / ry
d = np.sqrt(u*u + v*v)
ang = np.arctan2(v, u)                       # 0 = right, -pi/2 = top
# Crescent: a band just inside the rim, centred on the upper left.
band = np.exp(-((d - 0.80) / 0.075) ** 2)
around = np.exp(-((ang - np.radians(-128)) / np.radians(26)) ** 2)
cres = band * around * (d < 0.97)
# A second, fainter streak further in.
band2 = np.exp(-((d - 0.62) / 0.05) ** 2) * np.exp(-((ang - np.radians(-118)) / np.radians(14)) ** 2) * 0.35
# Sheen: a faint wash, brighter toward the top-left, inside the glass.
sheen = np.clip(0.07 * (1 - d) * (0.6 - 0.4 * (u + v) / 1.4), 0, None) * (d < 0.985)
a_h = np.clip(cres * 0.85 + band2 + sheen, 0, 1)
hl = Image.fromarray((a_h * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(W * 0.004))
a_h = np.asarray(hl).astype(np.float32) / 255
base = np.asarray(im).astype(np.float32) / 255
col = np.array([0.93, 0.96, 1.0], np.float32)
A = base[..., 3]; Aout = a_h + A * (1 - a_h)
rgb = (col * a_h[..., None] + base[..., :3] * A[..., None] * (1 - a_h[..., None])) / np.maximum(Aout[..., None], 1e-6)
outim = Image.fromarray((np.dstack([rgb, Aout]).clip(0, 1) * 255).astype(np.uint8), "RGBA")
outim.save(out)
print("ok", out)
