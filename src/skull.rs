//! A human skull as a signed distance field, and its mesh.
//!
//! The field is built from smooth-blended primitives to adult proportions:
//! the cranial vault with its occipital curve, flat base, temporal fossae,
//! ear canals and mastoid processes; the face with its brow ledge, deep
//! rounded-square orbits, pear-shaped nasal aperture under narrow nasal
//! bones, cheekbones and thin zygomatic arches; the maxilla with a
//! parabolic row of separate upper crowns; and the mandible with its
//! pointed chin, rising lower border, broad rami, coronoid processes and
//! condyles, carrying the lower crowns.
//!
//! One unit is 10 mm. x runs from the skull's right to its left as seen
//! from the front, y is up and z points out of the face. y = 0 is the
//! Frankfort plane through the ear canals and the orbit floors. The mesh
//! is moved so that the vertical axis through its origin, the axis the
//! greeting turns it about, runs through the middle of the skull's
//! bounding box; [`to_mesh`] moves a model point the same way.

use std::sync::OnceLock;

use crate::render3d::marching::{polygonise, Grid};
use crate::render3d::math::{vec3, Vec3};
use crate::render3d::mesh::Mesh;

/// A point well inside the cranium.
pub const CRANIUM_CENTRE: Vec3 = vec3(0.0, 4.0, -1.5);
/// Points inside the two orbits, just behind their rims.
pub const EYE_SOCKETS: [Vec3; 2] = [vec3(-3.2, 1.75, 7.4), vec3(3.2, 1.75, 7.4)];
/// A point inside the nasal aperture.
pub const NASAL_CAVITY: Vec3 = vec3(0.0, -0.8, 8.4);
/// A point on the forehead, between the brow and the hairline.
pub const FOREHEAD: Vec3 = vec3(0.0, 6.5, 8.6);
/// A point inside the bone at the right angle of the mandible (gonion).
pub const MANDIBLE_ANGLE: Vec3 = vec3(4.55, -6.3, 0.9);

/// The vertical axis the skull turns about, in model coordinates: through
/// the middle of its bounding box from left to right and front to back,
/// so no part swings towards or away from the viewer more than another.
pub const SPIN_AXIS: Vec3 = vec3(0.0, 0.0, 0.36);

/// Where model point `p` is in the mesh, whose origin is on the spin axis.
pub fn to_mesh(p: Vec3) -> Vec3 {
    p - SPIN_AXIS
}

/// Bregma, where the coronal and sagittal sutures meet on top.
pub const BREGMA: Vec3 = vec3(0.0, 11.3, 1.0);
/// Pterion, where the coronal suture ends low on the left temple.
pub const PTERION: Vec3 = vec3(5.6, 2.8, 3.6);
/// Lambda, where the sagittal and lambdoid sutures meet at the back.
pub const LAMBDA: Vec3 = vec3(0.0, 7.0, -7.8);
/// Asterion, where the lambdoid suture ends low behind the left ear.
pub const ASTERION: Vec3 = vec3(5.0, 0.4, -5.6);
/// The left superior temporal line's front, top and back, the curve
/// that bounds the temporal fossa.
const TEMPORAL_LINE: [Vec3; 3] = [
    vec3(5.0, 3.8, 6.4),
    vec3(-3.0, 14.0, 0.0),
    vec3(5.4, 4.0, -6.4),
];
/// Half the width of the shading of a suture or temporal line.
const GROOVE_HALF_WIDTH: f32 = 0.4;
/// How much a suture darkens the bone on its line.
const SUTURE_DARKNESS: f32 = 0.7;
/// How much a temporal line darkens the bone on its line.
const TEMPORAL_LINE_DARKNESS: f32 = 0.55;
/// The top of the condyle's neck, behind the sigmoid notch.
pub const CONDYLE_NECK: Vec3 = vec3(4.88, -1.8, -0.4);
/// The tip of the left coronoid process, under the zygomatic arch.
pub const CORONOID_TIP: Vec3 = vec3(4.6, -1.55, 2.45);

/// The unit normal of the plane through `a`, `b` and `c`, and its offset.
fn plane(a: Vec3, b: Vec3, c: Vec3) -> (Vec3, f32) {
    let n = (b - a).cross(c - a).normalize();
    (n, n.dot(a))
}

/// How much of the light the bone at `p` keeps once the sutures and the
/// temporal lines are drawn on it: 1 away from them, down to about 0.3
/// on a suture. The lines are where planes through the cranium's centre
/// meet its surface, so they follow the vault's curve.
pub fn groove_shade(p: Vec3) -> f32 {
    let m = mirrored(p);
    let line = |distance: f32, darkness: f32| {
        let t = distance / GROOVE_HALF_WIDTH;
        darkness * (1.0 - t * t).max(0.0)
    };
    let mut dark: f32 = 0.0;
    if m.y > 2.0 {
        let (n, d) = plane(CRANIUM_CENTRE, BREGMA, PTERION);
        dark = dark.max(line(n.dot(m) - d, SUTURE_DARKNESS));
    }
    if m.y > 5.0 && (LAMBDA.z..=BREGMA.z).contains(&m.z) {
        dark = dark.max(line(m.x, SUTURE_DARKNESS));
    }
    if m.y > 0.0 && m.z < -3.0 {
        let (n, d) = plane(CRANIUM_CENTRE, LAMBDA, ASTERION);
        dark = dark.max(line(n.dot(m) - d, SUTURE_DARKNESS));
    }
    if m.x > 4.0 && m.y > 1.0 {
        let [a, b, c] = TEMPORAL_LINE;
        let (n, d) = plane(a, b, c);
        dark = dark.max(line(n.dot(m) - d, TEMPORAL_LINE_DARKNESS));
    }
    1.0 - dark
}

/// One suture or temporal line, for checking how it is drawn: a point on
/// it and the unit directions along and across it there.
#[derive(Debug, Clone, Copy)]
pub struct Groove {
    /// A point on the line, on the bone's surface.
    pub point: Vec3,
    /// Along the line.
    pub along: Vec3,
    /// Across the line, along the surface.
    pub across: Vec3,
}

/// The surface point met marching from `from` along `dir`.
fn surface_from(from: Vec3, dir: Vec3) -> Vec3 {
    let dir = dir.normalize();
    let mut t = 0.0;
    while t < 20.0 && distance(from + dir * t) < 0.0 {
        t += 0.02;
    }
    from + dir * t
}

/// A point on each line visible from the left side: the coronal suture,
/// the lambdoid suture and the temporal line, with their directions.
pub fn suture_points() -> Vec<Groove> {
    let centre = CRANIUM_CENTRE;
    let on_plane = |a: Vec3, b: Vec3, toward: Vec3| {
        let point = surface_from(centre, toward - centre);
        let (n, _) = plane(centre, a, b);
        let outward = (point - centre).normalize();
        let along = n.cross(outward).normalize();
        Groove {
            point,
            along,
            across: n,
        }
    };
    let coronal = on_plane(BREGMA, PTERION, BREGMA.lerp(PTERION, 0.55));
    let lambdoid = on_plane(LAMBDA, ASTERION, LAMBDA.lerp(ASTERION, 0.4));
    // The temporal line's plane does not pass through the centre: march
    // out within it from a point inside the skull.
    let [a, b, c] = TEMPORAL_LINE;
    let (n, d) = plane(a, b, c);
    let inside = vec3(3.0, 0.0, -1.0);
    let inside = vec3(
        inside.x,
        (d - n.x * inside.x - n.z * inside.z) / n.y,
        inside.z,
    );
    let out = (vec3(1.0, 0.0, 0.0) - n * n.x).normalize();
    let point = surface_from(inside, out);
    let temporal = Groove {
        point,
        along: n.cross(out).normalize(),
        across: n,
    };
    vec![coronal, lambdoid, temporal]
}

/// The box the whole skull fits in, with room for the grid's margin.
const BOUNDS_MIN: Vec3 = vec3(-7.6, -10.2, -10.6);
/// The far corner of [`BOUNDS_MIN`]'s box.
const BOUNDS_MAX: Vec3 = vec3(7.6, 12.6, 10.8);
/// How far out the mesh probes for ambient occlusion: about an orbit's
/// depth, so orbits, the nose and the gaps between teeth darken.
const OCCLUSION_REACH: f32 = 4.0;

/// An ellipsoid around `c` with semi-axes `r`; a close bound near the
/// surface.
fn ellipsoid(p: Vec3, c: Vec3, r: Vec3) -> f32 {
    let q = p - c;
    let k0 = vec3(q.x / r.x, q.y / r.y, q.z / r.z).length();
    let k1 = vec3(q.x / (r.x * r.x), q.y / (r.y * r.y), q.z / (r.z * r.z)).length();
    if k1 == 0.0 {
        return -r.x.min(r.y).min(r.z);
    }
    k0 * (k0 - 1.0) / k1
}

/// A rod of radius `r` from `a` to `b` with rounded ends.
fn capsule(p: Vec3, a: Vec3, b: Vec3, r: f32) -> f32 {
    let pa = p - a;
    let ba = b - a;
    let t = (pa.dot(ba) / ba.dot(ba)).clamp(0.0, 1.0);
    (pa - ba * t).length() - r
}

/// A box of half extents `half` centred on the origin, its edges rounded
/// by `r` (included in `half`).
fn round_box(q: Vec3, half: Vec3, r: f32) -> f32 {
    let d = q.abs() - half + vec3(r, r, r);
    d.max(Vec3::ZERO).length() + d.x.max(d.y).max(d.z).min(0.0) - r
}

/// A rectangle of half extents (`hx`, `hy`) in 2D with corners rounded by
/// `r`.
fn round_rect(x: f32, y: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let dx = x.abs() - hx + r;
    let dy = y.abs() - hy + r;
    dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - r
}

/// The signed distance from 2D point `p` to the convex polygon `v`, whose
/// corners run counter-clockwise.
fn polygon(p: (f32, f32), v: &[(f32, f32)]) -> f32 {
    let mut d = f32::INFINITY;
    let mut inside = true;
    for i in 0..v.len() {
        let a = v[i];
        let b = v[(i + 1) % v.len()];
        let (ex, ey) = (b.0 - a.0, b.1 - a.1);
        let (wx, wy) = (p.0 - a.0, p.1 - a.1);
        let t = ((wx * ex + wy * ey) / (ex * ex + ey * ey)).clamp(0.0, 1.0);
        d = d.min((wx - ex * t).hypot(wy - ey * t));
        if ex * wy - ey * wx < 0.0 {
            inside = false;
        }
    }
    if inside {
        -d
    } else {
        d
    }
}

/// The union of `a` and `b`, blended over a width of `k`.
fn smin(a: f32, b: f32, k: f32) -> f32 {
    let h = (k - (a - b).abs()).max(0.0) / k;
    a.min(b) - h * h * k * 0.25
}

/// The intersection of `a` and `b`, blended over a width of `k`.
fn smax(a: f32, b: f32, k: f32) -> f32 {
    -smin(-a, -b, k)
}

/// `b` carved out of `a`, the cut edge rounded over a width of `k`.
fn carve(a: f32, b: f32, k: f32) -> f32 {
    smax(a, -b, k)
}

/// `p` mirrored onto the left half (x >= 0), for features that come in
/// pairs.
fn mirrored(p: Vec3) -> Vec3 {
    vec3(p.x.abs(), p.y, p.z)
}

/// The braincase: a long vault, wide at the parietal eminences, with a
/// steep forehead, the occipital curve at the back and a flat base, plus
/// the temporal bones and mastoid processes around the ears.
fn cranium(p: Vec3) -> f32 {
    let vault = ellipsoid(p, vec3(0.0, 3.2, -0.2), vec3(6.6, 8.2, 8.5));
    let parietal = ellipsoid(p, vec3(0.0, 5.4, -2.8), vec3(7.0, 5.6, 5.8));
    let frontal = ellipsoid(p, vec3(0.0, 4.8, 3.2), vec3(5.4, 6.4, 5.7));
    let occiput = ellipsoid(p, vec3(0.0, 2.4, -5.6), vec3(5.0, 5.0, 3.2));
    let mut d = smin(vault, parietal, 2.0);
    d = smin(d, frontal, 2.0);
    d = smin(d, occiput, 1.5);
    let m = mirrored(p);
    // Gentle swellings: the frontal and parietal eminences and the
    // external occipital protuberance.
    let frontal_eminence = ellipsoid(m, vec3(2.7, 7.0, 7.2), vec3(1.8, 1.8, 0.75));
    let parietal_eminence = ellipsoid(m, vec3(6.1, 6.2, -3.0), vec3(0.6, 1.6, 1.6));
    let protuberance = ellipsoid(p, vec3(0.0, 2.2, -9.0), vec3(0.8, 0.6, 0.5));
    d = smin(d, frontal_eminence, 1.0);
    d = smin(d, parietal_eminence, 1.0);
    d = smin(d, protuberance, 0.6);
    // The base is much flatter than the top.
    d = smax(d, -2.2 - p.y, 1.4);
    let temporal = ellipsoid(m, vec3(4.6, -0.8, -1.2), vec3(1.4, 1.6, 2.0));
    let mastoid = ellipsoid(m, vec3(5.0, -2.6, -2.1), vec3(0.85, 1.5, 1.0));
    d = smin(d, temporal, 1.0);
    d = smin(d, mastoid, 0.8);
    // The temporal fossa: a shallow hollow on each side above the arch,
    // narrowing the skull behind the orbits.
    let fossa = ellipsoid(m, vec3(6.9, 1.4, 2.8), vec3(2.0, 3.4, 3.2));
    carve(d, fossa, 1.2)
}

/// The facial skeleton above the teeth: the brow ledge, the bone around
/// the orbits and nose, the cheekbones and the maxilla.
fn face(p: Vec3) -> f32 {
    let m = mirrored(p);
    let mid_face = ellipsoid(p, vec3(0.0, 0.4, 6.4), vec3(4.6, 3.2, 2.9));
    let glabella = vec3(0.0, 3.6, 9.0);
    let brow_mid = vec3(2.7, 3.8, 8.5);
    let brow_end = vec3(5.0, 3.3, 6.9);
    let brow = smin(
        capsule(m, glabella, brow_mid, 0.62),
        capsule(m, brow_mid, brow_end, 0.52),
        0.4,
    );
    let lateral_rim = capsule(m, vec3(5.0, 3.3, 6.9), vec3(4.95, 0.2, 6.7), 0.55);
    let cheek = ellipsoid(m, vec3(4.8, -0.5, 6.0), vec3(1.55, 1.45, 1.75));
    let maxilla = ellipsoid(p, vec3(0.0, -2.9, 6.4), vec3(3.3, 1.7, 2.6));
    let nasal_bones = capsule(m, vec3(0.3, 2.8, 8.95), vec3(0.42, 0.9, 9.6), 0.38);
    let mut d = smin(mid_face, brow, 0.8);
    d = smin(d, lateral_rim, 0.9);
    d = smin(d, cheek, 1.2);
    d = smin(d, maxilla, 1.0);
    d = smin(d, nasal_bones, 0.6);
    smin(d, upper_alveolar(p), 0.6)
}

/// A zygomatic arch: a thin bar from the cheekbone back to just in front
/// of the ear canal, standing off the temporal wall.
fn zygomatic_arch(m: Vec3) -> f32 {
    let bar = capsule(m, vec3(5.8, -0.8, 5.2), vec3(6.1, -0.65, 0.2), 0.4);
    let root = capsule(m, vec3(6.0, -0.65, 0.2), vec3(5.1, -0.7, -0.3), 0.45);
    smin(bar, root, 0.4)
}

/// One orbit's hollow, in the mirrored frame: a rounded square opening
/// whose outer side sits lower and further back, narrowing to a deep cone
/// towards the optic canal.
fn orbit(m: Vec3) -> f32 {
    let centre = vec3(3.25, 1.75, 8.0);
    let q = m - centre;
    // Turn the outer side back about y, and down about z.
    let (sy, cy) = 0.38f32.sin_cos();
    let x1 = q.x * cy - q.z * sy;
    let z1 = q.x * sy + q.z * cy;
    let (sz, cz) = 0.12f32.sin_cos();
    let x2 = x1 * cz + q.y * sz;
    let y2 = -x1 * sz + q.y * cz;
    // The opening shrinks as it goes back, and its centre drifts inwards.
    let depth = (-z1).clamp(0.0, 4.6);
    let shrink = 1.0 - depth / 4.6 * 0.72;
    let x3 = x2 + depth * 0.22;
    let outline = round_rect(x3, y2, 2.0 * shrink, 1.75 * shrink, 1.35 * shrink);
    smax(outline, (z1 - 3.0).max(-z1 - 4.6), 0.3)
}

/// The nasal aperture: a pear, pointed at the top and wide at its base,
/// reaching back into the nasal cavity.
fn nasal_aperture(p: Vec3) -> f32 {
    let lobe = (p.x.abs() - 0.62).hypot(p.y + 1.45) - 0.62;
    let wedge = polygon((p.x, p.y), &[(0.0, 0.85), (-1.22, -1.4), (1.22, -1.4)]);
    let outline = smin(lobe, wedge, 0.3);
    let depth = (p.z - 8.0).abs() - 3.0;
    smax(outline, depth, 0.2)
}

/// The anterior nasal spine at the base of the nasal aperture.
fn nasal_spine(p: Vec3) -> f32 {
    capsule(p, vec3(0.0, -2.1, 8.4), vec3(0.0, -2.0, 9.25), 0.13)
}

/// The infratemporal space under each zygomatic arch, where the ramus,
/// its notch and the coronoid stand clear of the skull's side.
fn infratemporal(m: Vec3) -> f32 {
    ellipsoid(m, vec3(5.2, -2.6, 1.3), vec3(1.7, 1.5, 2.2))
}

/// The ear canal, a short tube into the side of the skull.
fn ear_canal(m: Vec3) -> f32 {
    let tube = (m.y + 0.4).hypot(m.z + 1.3) - 0.42;
    smax(tube, 4.6 - m.x, 0.2)
}

/// A dental arch: a parabola in the horizontal plane, `half_width` to
/// each side at its back ends, `depth` from its front to its ends.
struct Arch {
    /// Half the arch's width at its back ends.
    half_width: f32,
    /// The distance from the front of the arch back to its ends.
    depth: f32,
    /// Where the front of the arch sits along z.
    front_z: f32,
}

impl Arch {
    /// The arch's point at parameter `t` (0 at the front, 1 at the back
    /// end), in the horizontal plane.
    fn at(&self, t: f32) -> (f32, f32) {
        (self.half_width * t, self.front_z - self.depth * t * t)
    }

    /// The parameter of the arch point nearest to (`x`, `z`), by a few
    /// Newton steps on the squared distance.
    fn nearest(&self, x: f32, z: f32) -> f32 {
        let (w, d) = (self.half_width, self.depth);
        let mut t = (x / w).clamp(-1.3, 1.3);
        for _ in 0..4 {
            let dz = self.front_z - d * t * t - z;
            let slope = w * (w * t - x) - 2.0 * d * t * dz;
            let curve = w * w + 4.0 * d * d * t * t - 2.0 * d * dz;
            if curve <= 0.0 {
                break;
            }
            t = (t - slope / curve).clamp(-1.3, 1.3);
        }
        t
    }

    /// How far (`x`, `z`) lies outside the arch's curve (negative inside),
    /// and the parameter of the nearest arch point.
    fn offset(&self, x: f32, z: f32) -> (f32, f32) {
        let t = self.nearest(x, z);
        let (ax, az) = self.at(t);
        let (nx, nz) = (2.0 * self.depth * t, self.half_width);
        let len = nx.hypot(nz);
        (((x - ax) * nx + (z - az) * nz) / len, t)
    }

    /// The arch length from the front to parameter `t`, by summing short
    /// steps.
    fn length_to(&self, t: f32) -> f32 {
        const STEPS: usize = 64;
        (0..STEPS)
            .map(|i| {
                let a = self.at(t * i as f32 / STEPS as f32);
                let b = self.at(t * (i + 1) as f32 / STEPS as f32);
                (b.0 - a.0).hypot(b.1 - a.1)
            })
            .sum()
    }
}

/// The upper dental arch, about 60 mm across.
const UPPER_ARCH: Arch = Arch {
    half_width: 2.95,
    depth: 4.7,
    front_z: 8.75,
};

/// The lower arch, a little inside the upper one so the upper incisors
/// close in front of the lower.
const LOWER_ARCH: Arch = Arch {
    half_width: 2.75,
    depth: 4.6,
    front_z: 8.45,
};

/// One crown's size: width along the arch, height and thickness across
/// it, and the rounding of its edges.
struct Crown {
    /// Width along the arch.
    width: f32,
    /// Height of the visible crown.
    height: f32,
    /// Thickness across the arch.
    thickness: f32,
    /// Rounding of the crown's edges.
    round: f32,
}

/// Upper crowns of one side from the middle: two incisors, the canine,
/// two premolars and three molars. The incisors are narrow, the molars
/// broad.
const UPPER_CROWNS: [Crown; 8] = [
    Crown {
        width: 0.86,
        height: 1.05,
        thickness: 0.68,
        round: 0.2,
    },
    Crown {
        width: 0.66,
        height: 0.92,
        thickness: 0.62,
        round: 0.2,
    },
    Crown {
        width: 0.78,
        height: 1.05,
        thickness: 0.8,
        round: 0.3,
    },
    Crown {
        width: 0.7,
        height: 0.8,
        thickness: 0.9,
        round: 0.24,
    },
    Crown {
        width: 0.66,
        height: 0.76,
        thickness: 0.9,
        round: 0.24,
    },
    Crown {
        width: 1.02,
        height: 0.72,
        thickness: 1.08,
        round: 0.26,
    },
    Crown {
        width: 0.92,
        height: 0.68,
        thickness: 1.02,
        round: 0.26,
    },
    Crown {
        width: 0.84,
        height: 0.62,
        thickness: 0.96,
        round: 0.26,
    },
];

/// Lower crowns of one side from the middle.
const LOWER_CROWNS: [Crown; 8] = [
    Crown {
        width: 0.54,
        height: 0.9,
        thickness: 0.6,
        round: 0.18,
    },
    Crown {
        width: 0.6,
        height: 0.9,
        thickness: 0.62,
        round: 0.18,
    },
    Crown {
        width: 0.7,
        height: 1.0,
        thickness: 0.76,
        round: 0.28,
    },
    Crown {
        width: 0.7,
        height: 0.78,
        thickness: 0.84,
        round: 0.24,
    },
    Crown {
        width: 0.72,
        height: 0.76,
        thickness: 0.86,
        round: 0.24,
    },
    Crown {
        width: 1.1,
        height: 0.7,
        thickness: 1.04,
        round: 0.26,
    },
    Crown {
        width: 1.02,
        height: 0.66,
        thickness: 1.0,
        round: 0.26,
    },
    Crown {
        width: 0.95,
        height: 0.62,
        thickness: 0.96,
        round: 0.26,
    },
];

/// The gap left between neighbouring crowns along the arch, wide enough
/// to show as a dark column of dots on a medium terminal.
const CROWN_GAP: f32 = 0.3;
/// Half the open line left between the upper and lower back teeth.
const OCCLUSAL_HALF_GAP: f32 = 0.1;
/// The occlusal plane, where the upper and lower molars meet.
const OCCLUSAL_Y: f32 = -5.0;
/// How far the upper incisors reach below the lower incisal edges.
const OVERBITE: f32 = 0.2;

/// One placed crown: its centre, the arch direction and outward normal
/// there, and its half extents.
#[derive(Debug, Clone, Copy)]
struct Tooth {
    /// The crown's centre.
    centre: Vec3,
    /// The arch's direction at the crown, in the horizontal plane.
    along: Vec3,
    /// The arch's outward normal at the crown.
    out: Vec3,
    /// Half the crown's width, height and thickness.
    half: Vec3,
    /// Rounding of the crown's edges.
    round: f32,
}

/// The crowns of one side placed along `arch` by their widths, hanging
/// from (upper) or standing on (lower) the occlusal plane.
fn place_teeth(arch: &Arch, crowns: &[Crown], upper: bool) -> Vec<Tooth> {
    let mut teeth = Vec::with_capacity(crowns.len());
    let mut s = 0.0;
    let mut t = 0.0f32;
    for (i, crown) in crowns.iter().enumerate() {
        let target = s + crown.width / 2.0;
        // Walk t forward until the arch length reaches the crown's centre.
        while arch.length_to(t) < target {
            t += 0.002;
        }
        s += crown.width;
        let (x, z) = arch.at(t);
        let along = vec3(arch.half_width, 0.0, -2.0 * arch.depth * t).normalize();
        let out = vec3(-along.z, 0.0, along.x);
        // Incisors and canines overlap: uppers reach below, lowers sit
        // behind them.
        let front = i < 3;
        let edge = match (upper, front) {
            (true, true) => OCCLUSAL_Y - OVERBITE,
            (false, true) => OCCLUSAL_Y + OVERBITE,
            (true, false) => OCCLUSAL_Y + OCCLUSAL_HALF_GAP,
            (false, false) => OCCLUSAL_Y - OCCLUSAL_HALF_GAP,
        };
        let centre_y = if upper {
            edge + crown.height / 2.0
        } else {
            edge - crown.height / 2.0
        };
        teeth.push(Tooth {
            centre: vec3(x, centre_y, z),
            along,
            out,
            half: vec3(
                (crown.width - CROWN_GAP) / 2.0,
                crown.height / 2.0,
                crown.thickness / 2.0,
            ),
            round: crown.round,
        });
    }
    teeth
}

/// The placed upper crowns of one side, computed once.
fn upper_teeth_placed() -> &'static [Tooth] {
    static TEETH: OnceLock<Vec<Tooth>> = OnceLock::new();
    TEETH.get_or_init(|| place_teeth(&UPPER_ARCH, &UPPER_CROWNS, true))
}

/// The placed lower crowns of one side, computed once.
fn lower_teeth_placed() -> &'static [Tooth] {
    static TEETH: OnceLock<Vec<Tooth>> = OnceLock::new();
    TEETH.get_or_init(|| place_teeth(&LOWER_ARCH, &LOWER_CROWNS, false))
}

/// The centres of the six upper front teeth: the central incisors, the
/// lateral incisors and the canines, each pair right then left.
pub fn upper_front_teeth() -> [Vec3; 6] {
    let t = upper_teeth_placed();
    let pair = |c: Vec3| [vec3(-c.x, c.y, c.z), c];
    let [a, b] = pair(t[0].centre);
    let [c, d] = pair(t[1].centre);
    let [e, f] = pair(t[2].centre);
    [a, b, c, d, e, f]
}

/// The centres of the two upper central incisors, right then left.
pub fn upper_incisors() -> [Vec3; 2] {
    let c = upper_teeth_placed()[0].centre;
    [vec3(-c.x, c.y, c.z), c]
}

/// The distance to the nearest crown of `teeth`, mirrored to both sides.
/// Crowns are not blended into each other, so a gap stays between them.
fn crowns(p: Vec3, teeth: &[Tooth]) -> f32 {
    let m = mirrored(p);
    teeth
        .iter()
        .map(|tooth| {
            let q = m - tooth.centre;
            let local = vec3(q.dot(tooth.along), q.y, q.dot(tooth.out));
            round_box(local, tooth.half, tooth.round)
        })
        .fold(f32::INFINITY, f32::min)
}

/// The upper crowns, hanging below the maxilla.
fn upper_teeth(p: Vec3) -> f32 {
    if !(-5.6..=-3.6).contains(&p.y) || p.z < 2.5 {
        return f32::INFINITY;
    }
    crowns(p, upper_teeth_placed())
}

/// The lower crowns, standing on the mandible.
fn lower_teeth(p: Vec3) -> f32 {
    if !(-6.5..=-4.4).contains(&p.y) || p.z < 2.5 {
        return f32::INFINITY;
    }
    crowns(p, lower_teeth_placed())
}

/// The tooth-bearing rim of the maxilla, following the upper arch.
fn upper_alveolar(p: Vec3) -> f32 {
    let (offset, t) = UPPER_ARCH.offset(p.x, p.z);
    let ridge = round_rect(offset + 0.15, p.y + 3.25, 0.62, 1.0, 0.45);
    smax(ridge, (t.abs() - 1.08) * 3.0, 0.4)
}

/// A plate standing on the segment from `a` to `b` in the horizontal
/// plane, `half_thickness` either side, its bottom and top edges blended
/// from their heights at `a` to those at `b`.
fn plate(
    p: Vec3,
    a: Vec3,
    b: Vec3,
    half_thickness: f32,
    bottom: (f32, f32),
    top: (f32, f32),
) -> f32 {
    let pa = vec3(p.x - a.x, 0.0, p.z - a.z);
    let ba = vec3(b.x - a.x, 0.0, b.z - a.z);
    let t = (pa.dot(ba) / ba.dot(ba)).clamp(0.0, 1.0);
    let across = (pa - ba * t).length();
    let low = bottom.0 + (bottom.1 - bottom.0) * t;
    let high = top.0 + (top.1 - top.0) * t;
    let half = (high - low) / 2.0;
    round_rect(
        across,
        p.y - (low + half),
        half_thickness,
        half,
        half_thickness,
    )
}

/// The ramus in the mirrored frame: a broad flat plate rising from the
/// angle, its back edge leaning back at about 120 degrees to the lower
/// border, topped by the condyle in front of the ear canal and the
/// coronoid process under the arch, with the notch between them.
fn ramus(m: Vec3) -> f32 {
    // The outline in the (z, y) plane, counter-clockwise seen from the
    // left: angle, front foot, coronoid tip, condyle neck.
    let outline = polygon(
        (m.z, m.y),
        &[(0.75, -6.75), (3.4, -5.6), (2.5, -1.4), (-0.35, -1.5)],
    );
    // The sigmoid notch between the coronoid and the condyle, and the
    // hollow of the back border.
    let notch = (m.z - 1.05).hypot(m.y + 1.0) - 1.25;
    let hollow = (m.z + 1.6).hypot(m.y + 4.1) - 1.7;
    let flat = carve(carve(outline - 0.3, notch, 0.4), hollow, 0.4);
    // The condyles stand wider apart than the angles.
    let mid_x = 4.6 + (m.y + 6.3) * 0.06;
    let mut body = smax(flat, (m.x - mid_x).abs() - 0.22, 0.2);
    // Thick rounded borders front and back around a thinner plate.
    // A concave back border, a thin front border rising to the pointed
    // coronoid, and a lower border flaring out at the angle.
    let back_border = capsule(m, vec3(4.75, -6.5, 0.8), vec3(4.8, -4.1, 0.5), 0.4).min(capsule(
        m,
        vec3(4.8, -4.1, 0.5),
        vec3(4.85, -1.9, -0.3),
        0.38,
    ));
    let front_border = capsule(m, vec3(4.5, -5.4, 3.2), vec3(4.6, -1.5, 2.45), 0.22);
    let lower_border = capsule(m, vec3(4.85, -6.55, 0.95), vec3(4.25, -6.2, 3.4), 0.36);
    body = smin(body, back_border.min(front_border).min(lower_border), 0.4);
    let neck = capsule(m, vec3(4.85, -2.2, -0.35), vec3(4.9, -1.15, -0.45), 0.42);
    let condyle = ellipsoid(m, vec3(4.95, -0.95, -0.45), vec3(1.0, 0.45, 0.55));
    smin(body, neck.min(condyle), 0.35)
}

/// The lower jaw: U-shaped from above, deep at the pointed chin, its
/// lower border rising back to the angles, the rami rising from there.
fn mandible(p: Vec3) -> f32 {
    let m = mirrored(p);
    // The body under the lower crowns, deepest at the chin.
    let (offset, t) = LOWER_ARCH.offset(p.x, p.z);
    let along = t.abs().min(1.0);
    let bottom = -9.1 + 0.75 * along;
    let top = -5.95;
    let half = (top - bottom) / 2.0;
    let mut body = round_rect(offset + 0.1, p.y - (bottom + half), 0.6, half, 0.5);
    body = smax(body, (t.abs() - 1.02) * 3.0, 0.4);
    // From the back of the crowns out and back to the angle.
    let (bx, bz) = LOWER_ARCH.at(1.0);
    let back = plate(
        m,
        vec3(bx + 0.1, 0.0, bz),
        MANDIBLE_ANGLE,
        0.5,
        (-8.35, -6.6),
        (-5.95, -5.3),
    );
    let chin = ellipsoid(p, vec3(0.0, -8.3, 8.4), vec3(1.3, 0.7, 0.42));
    let tubercles = ellipsoid(m, vec3(1.05, -8.5, 8.05), vec3(0.55, 0.4, 0.38));
    let mut d = smin(body, back, 0.8);
    d = smin(d, ramus(m), 0.9);
    d = smin(d, chin, 1.0);
    smin(d, tubercles, 0.8)
}

/// The signed distance from `p` to the skull's surface: negative inside
/// the bone, positive outside. Far from the surface it is a bound rather
/// than the exact distance.
pub fn distance(p: Vec3) -> f32 {
    let m = mirrored(p);
    let mut skull = smin(cranium(p), face(p), 1.0);
    skull = carve(skull, orbit(m), 0.6);
    skull = carve(skull, nasal_aperture(p), 0.2);
    skull = carve(skull, ear_canal(m), 0.2);
    skull = carve(skull, infratemporal(m), 0.5);
    skull = smin(skull, zygomatic_arch(m), 0.7);
    skull = skull.min(nasal_spine(p));
    skull = smin(skull, upper_teeth(p), 0.08);
    let jaw = smin(mandible(p), lower_teeth(p), 0.08);
    skull.min(jaw)
}

/// The skull's mesh, polygonised on a grid with `points` grid points along
/// its tallest side and moved so its origin is on [`SPIN_AXIS`].
pub fn build_mesh(points: usize) -> Mesh {
    let size = BOUNDS_MAX - BOUNDS_MIN;
    let cell = size.y / (points.max(2) - 1) as f32;
    let count = |extent: f32| (extent / cell).ceil() as usize + 1;
    let dims = [count(size.x), count(size.y), count(size.z)];
    let grid = Grid::sample(BOUNDS_MIN, cell, dims, distance);
    let mut mesh = polygonise(&grid, OCCLUSION_REACH);
    for (open, p) in mesh.occlusion.iter_mut().zip(&mesh.positions) {
        *open *= groove_shade(*p);
    }
    mesh.translate(-SPIN_AXIS);
    mesh
}

/// Grid points along the tallest side of the shared mesh. Unit tests run
/// in debug builds, where a fine grid takes seconds, so they use a coarse
/// one.
#[cfg(not(test))]
pub const MESH_POINTS: usize = 128;
/// Grid points along the tallest side of the shared mesh in unit tests.
#[cfg(test)]
pub const MESH_POINTS: usize = 64;

/// The skull's mesh, built on first use and kept for the life of the
/// process.
pub fn mesh() -> &'static Mesh {
    static MESH: OnceLock<Mesh> = OnceLock::new();
    MESH.get_or_init(|| build_mesh(MESH_POINTS))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How far from `from` along `dir` the surface is first met, marching
    /// in steps of 0.05 cm up to 20 cm; the start must be inside.
    fn exit(from: Vec3, dir: Vec3) -> f32 {
        let dir = dir.normalize();
        let mut t = 0.0;
        while t < 20.0 && distance(from + dir * t) < 0.0 {
            t += 0.05;
        }
        t
    }

    /// The breadth across x through `centre`, measured from the inside.
    fn breadth(centre: Vec3) -> f32 {
        exit(centre, vec3(1.0, 0.0, 0.0)) + exit(centre, vec3(-1.0, 0.0, 0.0))
    }

    #[test]
    fn the_cranium_is_solid() {
        assert!(distance(CRANIUM_CENTRE) < -2.0);
    }

    #[test]
    fn eye_sockets_and_nasal_aperture_are_holes() {
        for eye in EYE_SOCKETS {
            assert!(distance(eye) > 0.3, "eye socket at {eye:?} is filled");
            // Deep: well behind the rim it is still open.
            assert!(distance(eye - vec3(0.0, 0.0, 1.5)) > 0.0);
        }
        assert!(distance(NASAL_CAVITY) > 0.1, "nasal aperture is filled");
        // Bone between the orbits and above the nasal aperture.
        assert!(distance(vec3(0.0, 2.0, 8.6)) < 0.0, "no nasal bridge");
    }

    #[test]
    fn far_away_is_outside() {
        for p in [
            vec3(30.0, 0.0, 0.0),
            vec3(0.0, 30.0, 0.0),
            vec3(0.0, 0.0, -30.0),
        ] {
            assert!(distance(p) > 10.0);
        }
    }

    #[test]
    fn the_skull_is_left_right_symmetric() {
        for p in [
            vec3(3.0, 1.0, 5.0),
            vec3(5.0, -4.0, 2.0),
            vec3(2.0, -9.0, 4.0),
        ] {
            let mirrored = vec3(-p.x, p.y, p.z);
            assert!((distance(p) - distance(mirrored)).abs() < 1e-4);
        }
    }

    #[test]
    fn the_cranium_has_adult_proportions() {
        let length =
            exit(CRANIUM_CENTRE, vec3(0.0, 0.0, 1.0)) + exit(CRANIUM_CENTRE, vec3(0.0, 0.0, -1.0));
        assert!((length - 18.5).abs() < 1.0, "length {length}");
        let widest = (0..20)
            .map(|i| breadth(vec3(0.0, 3.0 + i as f32 * 0.25, -2.5)))
            .fold(0.0, f32::max);
        assert!((widest - 14.0).abs() < 0.8, "breadth {widest}");
        assert!(
            length > widest,
            "the side view is longer than the skull is wide"
        );
        let top = exit(vec3(0.0, 4.0, -1.0), vec3(0.0, 1.0, 0.0)) + 4.0;
        assert!(
            (top + 2.0 - 13.0).abs() < 1.0,
            "basion to bregma {}",
            top + 2.0
        );
    }

    #[test]
    fn cheekbones_are_wider_than_the_jaw() {
        let zygomatic = (0..12)
            .map(|i| breadth(vec3(0.0, -0.7, 0.4 + i as f32 * 0.4)))
            .fold(0.0, f32::max);
        assert!(
            (zygomatic - 13.0).abs() < 0.8,
            "zygomatic breadth {zygomatic}"
        );
        let gonion = MANDIBLE_ANGLE;
        let bigonial = 2.0 * (gonion.x + exit(gonion, vec3(1.0, 0.0, 0.0)));
        assert!((bigonial - 10.0).abs() < 0.8, "bigonial breadth {bigonial}");
        assert!(zygomatic > bigonial + 2.0);
    }

    #[test]
    fn upper_front_teeth_are_separate_crowns() {
        let incisors = upper_incisors();
        for c in incisors {
            assert!(distance(c) < 0.0, "tooth at {c:?} is missing");
        }
        // The incisal end of the gap between the two central incisors.
        let gap = incisors[0].lerp(incisors[1], 0.5) - vec3(0.0, 0.35, 0.0);
        assert!(distance(gap) > 0.0, "the teeth are fused at {gap:?}");
    }

    #[test]
    fn the_sigmoid_notch_is_a_gap_between_coronoid_and_condyle() {
        // Along the ramus' plane at the notch's depth, from the condyle's
        // neck forward to the coronoid process.
        assert!(distance(CONDYLE_NECK) < 0.0, "no condyle neck");
        assert!(distance(CORONOID_TIP) < 0.0, "no coronoid process");
        let middle = CONDYLE_NECK.lerp(CORONOID_TIP, 0.5);
        assert!(distance(middle) > 0.2, "the notch is filled at {middle:?}");
        // The coronoid reaches up under the zygomatic arch, which lies
        // just above it and further out.
        assert!(distance(vec3(6.0, CORONOID_TIP.y + 0.9, CORONOID_TIP.z)) < 0.0);
    }

    #[test]
    fn the_upper_and_lower_teeth_meet_at_an_open_occlusal_line() {
        let molar = upper_teeth_placed()[5].centre;
        let between = vec3(molar.x, OCCLUSAL_Y, molar.z);
        assert!(
            distance(between) > 0.0,
            "the crowns are fused at {between:?}"
        );
        assert!(distance(between + vec3(0.0, 0.4, 0.0)) < 0.0);
        assert!(distance(between - vec3(0.0, 0.4, 0.0)) < 0.0);
    }

    #[test]
    fn sutures_and_temporal_lines_shade_darker_than_the_vault() {
        for line in suture_points() {
            let shade = groove_shade(line.point);
            assert!(shade < 0.6, "{line:?} has shade {shade}");
            let aside = line.point + line.across * 2.0;
            assert!(groove_shade(aside) > 0.95, "{aside:?} is darkened too");
        }
    }

    #[test]
    fn a_coarse_mesh_is_closed_and_fills_the_head() {
        let mesh = build_mesh(36);
        assert!(mesh.triangles.len() > 2000);
        assert!(mesh.is_closed());
        let b = mesh.bounds().unwrap();
        assert!(b.max.y - b.min.y > 19.0, "{b:?}");
        assert!((b.max.x + b.min.x).abs() < 0.5, "off centre: {b:?}");
    }
}
