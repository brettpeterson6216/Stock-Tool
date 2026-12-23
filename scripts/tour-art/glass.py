"""The landing-page magnifying glass, in the look Brett chose (Dec 23 2026):
a thin polished brass rim with a flat top, a domed clear lens with one soft
window highlight, a brass neck and ferrule, a knurled black grip and a brass
end cap. Seen from above at a slight tilt (aperture height / width = 0.878,
which the page's lens window expects). Rendered in Cycles with a transparent
background and transparent glass, so the page shows through the lens; the
glass keeps its highlight, and the rim and handle cast a soft shadow.
Writes the PNG and a JSON giving the lens centre and inner radius."""
import bpy, math, json, sys
from mathutils import Vector
from bpy_extras.object_utils import world_to_camera_view

args = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
RES = int(args[0]) if args else 800
SAMPLES = int(args[1]) if len(args) > 1 else 24
OUT = args[2] if len(args) > 2 else "/tmp/mag2.png"
TILT = math.radians(float(args[3]) if len(args) > 3 else 25)

bpy.ops.wm.read_factory_settings(use_empty=True)
sc = bpy.context.scene

def principled(name):
    m = bpy.data.materials.new(name); m.use_nodes = True
    return m, m.node_tree, m.node_tree.nodes["Principled BSDF"]

def mat_brass():
    m, nt, b = principled("brass")
    b.inputs["Base Color"].default_value = (0.66, 0.45, 0.21, 1)
    b.inputs["Metallic"].default_value = 1.0
    b.inputs["Roughness"].default_value = 0.2
    n = nt.nodes.new("ShaderNodeTexNoise"); n.inputs["Scale"].default_value = 90; n.inputs["Detail"].default_value = 8
    r = nt.nodes.new("ShaderNodeMapRange"); r.inputs["To Min"].default_value = 0.2; r.inputs["To Max"].default_value = 0.34
    nt.links.new(n.outputs["Fac"], r.inputs["Value"]); nt.links.new(r.outputs["Result"], b.inputs["Roughness"])
    return m

def mat_grip():
    m, nt, b = principled("grip")
    b.inputs["Base Color"].default_value = (0.012, 0.012, 0.013, 1)
    b.inputs["Roughness"].default_value = 0.45
    b.inputs["Metallic"].default_value = 0.35
    tc = nt.nodes.new("ShaderNodeTexCoord")
    # Knurling: two sets of fine bands crossing at an angle.
    bands = []
    for rot in (0.95, -0.95):
        mp = nt.nodes.new("ShaderNodeMapping"); mp.inputs["Rotation"].default_value = (0, 0, rot)
        nt.links.new(tc.outputs["Object"], mp.inputs["Vector"])
        w = nt.nodes.new("ShaderNodeTexWave"); w.inputs["Scale"].default_value = 60; w.wave_profile = "TRI"
        nt.links.new(mp.outputs["Vector"], w.inputs["Vector"]); bands.append(w)
    mul = nt.nodes.new("ShaderNodeMath"); mul.operation = "MULTIPLY"
    nt.links.new(bands[0].outputs["Fac"], mul.inputs[0]); nt.links.new(bands[1].outputs["Fac"], mul.inputs[1])
    bump = nt.nodes.new("ShaderNodeBump"); bump.inputs["Strength"].default_value = 0.9; bump.inputs["Distance"].default_value = 0.02
    nt.links.new(mul.outputs["Value"], bump.inputs["Height"]); nt.links.new(bump.outputs["Normal"], b.inputs["Normal"])
    return m

def mat_glass():
    # Refraction only: the highlight is painted afterwards, so the glass stays clean.
    m = bpy.data.materials.new("glass"); m.use_nodes = True
    nt = m.node_tree; out = nt.nodes["Material Output"]
    for n in list(nt.nodes):
        if n.type != "OUTPUT_MATERIAL": nt.nodes.remove(n)
    rf = nt.nodes.new("ShaderNodeBsdfRefraction"); rf.inputs["IOR"].default_value = 1.52; rf.inputs["Roughness"].default_value = 0.0
    rf.inputs["Color"].default_value = (0.99, 0.99, 1.0, 1)
    nt.links.new(rf.outputs["BSDF"], out.inputs["Surface"])
    return m

BRASS, GRIP, GLASS = mat_brass(), mat_grip(), mat_glass()

def finish(o, mat, bevel=None):
    o.data.materials.clear(); o.data.materials.append(mat)
    for p in o.data.polygons: p.use_smooth = True
    if bevel:
        mod = o.modifiers.new("bevel", "BEVEL"); mod.width = bevel; mod.segments = 5; mod.limit_method = "ANGLE"
    return o

# Rim: a flat-topped brass tube with rounded edges.
bpy.ops.mesh.primitive_cylinder_add(vertices=384, radius=1.095, depth=0.22)
rim = bpy.context.object
bpy.ops.mesh.primitive_cylinder_add(vertices=384, radius=0.985, depth=0.3)
cut = bpy.context.object
b = rim.modifiers.new("cut", "BOOLEAN"); b.object = cut; b.operation = "DIFFERENCE"
bpy.context.view_layer.objects.active = rim; bpy.ops.object.modifier_apply(modifier="cut")
bpy.data.objects.remove(cut, do_unlink=True)
finish(rim, BRASS, bevel=0.024)
# A fine inner lip that holds the glass.
bpy.ops.mesh.primitive_torus_add(major_radius=0.988, minor_radius=0.012, major_segments=384, minor_segments=24, location=(0, 0, 0.07))
finish(bpy.context.object, BRASS)

# Lens: domed on both faces.
bpy.ops.mesh.primitive_uv_sphere_add(radius=1.0, segments=192, ring_count=96, location=(0, 0, 0.0))
lens = finish(bpy.context.object, GLASS); lens.scale = (0.986, 0.986, 0.07)
lens.visible_shadow = False

# Handle, to the lower right.
ANG = math.radians(-38)
axis = Vector((math.cos(ANG), math.sin(ANG), 0))
def along(d): return axis * d
def cyl(r1, r2, length, start, mat, verts=128, bevel=None):
    bpy.ops.mesh.primitive_cone_add(vertices=verts, radius1=r1, radius2=r2, depth=length, location=along(start + length / 2))
    o = bpy.context.object; o.rotation_euler = (0, math.radians(90), ANG)
    return finish(o, mat, bevel)

cyl(0.06, 0.06, 0.12, 1.08, BRASS)                   # neck
cyl(0.085, 0.11, 0.08, 1.19, BRASS, bevel=0.012)     # collar
cyl(0.125, 0.125, 0.22, 1.27, BRASS, bevel=0.016)    # ferrule
cyl(0.134, 0.134, 0.035, 1.49, BRASS, bevel=0.01)    # ferrule lip
cyl(0.14, 0.15, 0.78, 1.525, GRIP, bevel=0.014)      # knurled grip
cyl(0.155, 0.155, 0.06, 2.305, BRASS, bevel=0.014)   # end band
bpy.ops.mesh.primitive_uv_sphere_add(radius=0.155, segments=96, ring_count=48, location=along(2.37))
cap = finish(bpy.context.object, BRASS); cap.rotation_euler = (0, math.radians(90), ANG); cap.scale = (0.4, 1, 1)

# Shadow catcher: the desk.
bpy.ops.mesh.primitive_plane_add(size=40, location=(0, 0, -0.32))
desk = bpy.context.object; desk.is_shadow_catcher = True
desk.visible_transmission = False; desk.visible_glossy = False

def area(name, loc, energy, size=(1, 1), target=(0, 0, 0)):
    bpy.ops.object.light_add(type="AREA", location=loc)
    l = bpy.context.object; l.data.energy = energy; l.data.shape = "RECTANGLE"
    l.data.size, l.data.size_y = size
    l.rotation_euler = (Vector(target) - l.location).to_track_quat("-Z", "Y").to_euler()
    return l
# A soft window, high and to the upper left: the crescent highlight on the glass.
area("window", (-2.6, 3.4, 7.5), 900, (2.2, 1.2))
# A large dim top light: the spotlight the scene sits under.
area("top", (-2.8, 3.2, 8.5), 1500, (4, 4))
# Rim lights for the brass edges.
area("left", (-6, -1, 1.6), 260, (0.3, 6))
area("right", (6, 1.5, 2.2), 200, (0.3, 6))

w = bpy.data.worlds.new("w"); sc.world = w; w.use_nodes = True
w.node_tree.nodes["Background"].inputs["Color"].default_value = (0.02, 0.02, 0.022, 1)

# Camera: above, tilted back so the lens reads as an ellipse of 0.878.
dist = 18
cam_loc = Vector((0.75, -0.75 - dist * math.sin(TILT), dist * math.cos(TILT)))
bpy.ops.object.camera_add(location=cam_loc)
cam = bpy.context.object
cam.rotation_euler = (TILT, 0, 0)
cam.data.lens = 140; cam.data.sensor_width = 36
sc.camera = cam

r = sc.render
r.engine = "CYCLES"; sc.cycles.device = "CPU"
sc.cycles.samples = SAMPLES; sc.cycles.use_denoising = True
sc.cycles.max_bounces = 12; sc.cycles.transmission_bounces = 12; sc.cycles.glossy_bounces = 8
r.film_transparent = True
sc.cycles.film_transparent_glass = True
sc.cycles.film_transparent_roughness = 0.1
r.resolution_x = r.resolution_y = RES; r.resolution_percentage = 100
r.image_settings.file_format = "PNG"; r.image_settings.color_mode = "RGBA"; r.image_settings.color_depth = "8"
sc.view_settings.view_transform = "AgX"; sc.view_settings.look = "AgX - Medium High Contrast"
r.filepath = OUT

bpy.context.view_layer.update()
def px(p):
    v = world_to_camera_view(sc, cam, Vector(p)); return (v.x * RES, (1 - v.y) * RES)
c = px((0, 0, 0.0)); e = px((0.985, 0, 0.0)); top = px((0, 0.985, 0.0))
json.dump({"size": RES, "cx": c[0], "cy": c[1], "r": abs(e[0] - c[0]), "ry": abs(top[1] - c[1])}, open(OUT.replace(".png", ".json"), "w"))
bpy.ops.render.render(write_still=True)
print("done", OUT)
