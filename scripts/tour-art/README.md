# Home page tour art

- `glass.py` — the magnifying glass, rendered in Blender (bpy 4.3, Cycles) with a transparent background:
  `python glass.py -- 1500 32 glass.png 24` (size, samples, output, tilt in degrees). Writes `glass.json` with the lens centre and inner radius.
- `highlight.py glass.png glass.json out.png` — paints the window highlight on the lens.
- `desk.py` — the desk texture.

The page needs the lens centre and inner radius as fractions of the image width: `GX`, `GY`, `GR` at the top of `public/app/tour.js` (from `glass.json`: cx/size, cy/size, r/size). The lens aperture must stay at height/width 0.878 (tilt 24°).
