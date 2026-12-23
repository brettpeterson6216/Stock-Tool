"""The dark desk texture behind the home page tour (public/app/tour/desk.webp):
a tileable 1024px charcoal paper with fine tooth, fibres and faint mottling."""
import numpy as np
from PIL import Image
rng = np.random.default_rng(11); N = 1024
ky = np.fft.fftfreq(N)[:, None]; kx = np.fft.fftfreq(N)[None, :]
def band(lo, hi, aniso=(1, 1)):
    f = np.fft.fft2(rng.standard_normal((N, N)))
    k = np.sqrt((kx * aniso[0]) ** 2 + (ky * aniso[1]) ** 2) + 1e-9
    o = np.real(np.fft.ifft2(f * np.exp(-(k / hi) ** 2) * (1 - np.exp(-(k / lo) ** 2))))
    return (o - o.mean()) / o.std()
v = 0.118 + 0.011 * band(0.12, 0.5) + 0.008 * band(0.03, 0.12) + 0.006 * band(0.01, 0.25, (0.15, 1.0)) + 0.004 * band(0.002, 0.02)
rgb = np.stack([v, v * 0.99, v * 0.965], -1).clip(0, 1)
Image.fromarray((rgb * 255).astype(np.uint8)).save("desk.webp", "WEBP", quality=80, method=6)
