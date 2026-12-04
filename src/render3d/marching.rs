//! Turning a signed distance field into a triangle mesh.
//!
//! The field is sampled once on a regular grid; each grid cube is then
//! polygonised by marching cubes in its tetrahedral form: every cube is
//! split into six tetrahedra around its main diagonal and each tetrahedron
//! is cut where the field changes sign. That form needs only three cases
//! instead of the 256-entry cube table and has no ambiguous cases, so the
//! surface of a closed field always comes out closed.

use super::math::{vec3, Vec3};
use super::mesh::Mesh;

/// A signed distance field sampled on a regular grid: negative inside the
/// surface, positive outside.
#[derive(Debug, Clone)]
pub struct Grid {
    /// The position of grid point (0, 0, 0).
    pub origin: Vec3,
    /// The distance between neighbouring grid points.
    pub cell: f32,
    /// The number of grid points along x, y and z.
    pub dims: [usize; 3],
    /// The field at every grid point, x fastest, then y, then z.
    pub values: Vec<f32>,
}

/// Ambient occlusion: the fractions of the reach at which the field is
/// probed along each vertex normal.
const OCCLUSION_PROBES: [f32; 6] = [0.12, 0.24, 0.38, 0.56, 0.76, 1.0];
/// How strongly a crowded neighbourhood darkens a vertex.
const OCCLUSION_STRENGTH: f32 = 2.5;
/// No vertex index has been made for this edge yet.
const NO_VERTEX: u32 = u32::MAX;
/// The cube corner bit for each axis: corner `m` sits at x = m & 1,
/// y = (m >> 1) & 1, z = (m >> 2) & 1.
const AXIS_BITS: [usize; 3] = [1, 2, 4];
/// The six orders the axes can be stepped in. Each order is one
/// tetrahedron of the cube, from corner 0 to corner 7, so all six share the
/// main diagonal and neighbouring cubes cut their shared faces the same way.
const AXIS_ORDERS: [[usize; 2]; 6] = [[0, 1], [0, 2], [1, 0], [1, 2], [2, 0], [2, 1]];

impl Grid {
    /// Samples `field` at every point of a grid starting at `origin` with
    /// `dims` points spaced `cell` apart, spread over the available cores.
    pub fn sample<F>(origin: Vec3, cell: f32, dims: [usize; 3], field: F) -> Grid
    where
        F: Fn(Vec3) -> f32 + Sync,
    {
        let [nx, ny, nz] = dims;
        let slab = nx * ny;
        let mut values = vec![0.0; slab * nz];
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        let slabs_per_thread = nz.div_ceil(threads).max(1);
        let field = &field;
        std::thread::scope(|scope| {
            for (chunk_index, chunk) in values.chunks_mut(slabs_per_thread * slab).enumerate() {
                let first = chunk_index * slabs_per_thread * slab;
                scope.spawn(move || {
                    for (n, v) in chunk.iter_mut().enumerate() {
                        let at = first + n;
                        let (i, j, k) = (at % nx, (at / nx) % ny, at / slab);
                        *v = field(origin + vec3(i as f32, j as f32, k as f32) * cell);
                    }
                });
            }
        });
        Grid {
            origin,
            cell,
            dims,
            values,
        }
    }

    /// The index of grid point (i, j, k) in `values`.
    fn index(&self, i: usize, j: usize, k: usize) -> usize {
        i + self.dims[0] * (j + self.dims[1] * k)
    }

    /// The field at grid point (i, j, k).
    pub fn value(&self, i: usize, j: usize, k: usize) -> f32 {
        self.values[self.index(i, j, k)]
    }

    /// The position of grid point (i, j, k).
    fn position(&self, i: usize, j: usize, k: usize) -> Vec3 {
        self.origin + vec3(i as f32, j as f32, k as f32) * self.cell
    }

    /// The field at any point, interpolated between the eight nearest grid
    /// points. A point outside the grid takes the value at the nearest
    /// point of the grid plus its distance from there, which keeps it a
    /// distance bound.
    pub fn trilinear(&self, p: Vec3) -> f32 {
        let local = (p - self.origin) * (1.0 / self.cell);
        let mut base = [0usize; 3];
        let mut frac = [0.0f32; 3];
        let mut outside = 0.0f32;
        for (axis, coord) in [local.x, local.y, local.z].into_iter().enumerate() {
            let last = self.dims[axis].saturating_sub(1);
            let c = coord.clamp(0.0, last as f32);
            outside += (coord - c) * (coord - c);
            let b = (c.floor() as usize).min(last.saturating_sub(1));
            base[axis] = b;
            frac[axis] = c - b as f32;
        }
        let [i, j, k] = base;
        let [fx, fy, fz] = frac;
        let at = |di: usize, dj: usize, dk: usize| {
            let clamp = |v: usize, axis: usize| v.min(self.dims[axis] - 1);
            self.value(clamp(i + di, 0), clamp(j + dj, 1), clamp(k + dk, 2))
        };
        let lerp = |a: f32, b: f32, t: f32| a + (b - a) * t;
        let x00 = lerp(at(0, 0, 0), at(1, 0, 0), fx);
        let x10 = lerp(at(0, 1, 0), at(1, 1, 0), fx);
        let x01 = lerp(at(0, 0, 1), at(1, 0, 1), fx);
        let x11 = lerp(at(0, 1, 1), at(1, 1, 1), fx);
        lerp(lerp(x00, x10, fy), lerp(x01, x11, fy), fz) + outside.sqrt() * self.cell
    }

    /// The field's gradient at grid point (i, j, k), by central
    /// differences, one-sided at the grid's edges.
    fn gradient(&self, i: usize, j: usize, k: usize) -> Vec3 {
        let point = [i, j, k];
        let mut g = [0.0f32; 3];
        for (axis, slot) in g.iter_mut().enumerate() {
            let lo = point[axis].saturating_sub(1);
            let hi = (point[axis] + 1).min(self.dims[axis] - 1);
            let (mut a, mut b) = (point, point);
            a[axis] = lo;
            b[axis] = hi;
            let span = (hi - lo) as f32 * self.cell;
            if span > 0.0 {
                *slot = (self.value(b[0], b[1], b[2]) - self.value(a[0], a[1], a[2])) / span;
            }
        }
        vec3(g[0], g[1], g[2])
    }

    /// The light reaching surface point `p` with outward normal `n`, from
    /// 0 to 1: probes step out along the normal, and every probe that finds
    /// other surface closer than its own distance darkens the point.
    fn occlusion(&self, p: Vec3, n: Vec3, reach: f32) -> f32 {
        let mut hidden = 0.0;
        for fraction in OCCLUSION_PROBES {
            let h = reach * fraction;
            let d = self.trilinear(p + n * h);
            hidden += ((h - d) / h).max(0.0);
        }
        let mean = hidden / OCCLUSION_PROBES.len() as f32;
        (1.0 - OCCLUSION_STRENGTH * mean).clamp(0.0, 1.0)
    }
}

/// Builds the mesh cube by cube, sharing each vertex between the cubes and
/// tetrahedra that meet at its edge.
struct Builder<'a> {
    /// The sampled field.
    grid: &'a Grid,
    /// The mesh so far.
    mesh: Mesh,
    /// The vertex made on each grid edge, by the edge's lower grid point
    /// times 7 plus its direction (a corner bit mask, 1 to 7) minus 1.
    edge_vertex: Vec<u32>,
}

impl Builder<'_> {
    /// The grid point at corner `mask` of the cube whose lowest corner is
    /// (i, j, k).
    fn corner(i: usize, j: usize, k: usize, mask: usize) -> [usize; 3] {
        [i + (mask & 1), j + ((mask >> 1) & 1), k + ((mask >> 2) & 1)]
    }

    /// The vertex where the field crosses zero between corners `lo` and
    /// `hi` of the cube at `base`; `lo`'s bits are a subset of `hi`'s.
    fn vertex(&mut self, base: [usize; 3], lo: usize, hi: usize) -> u32 {
        let [i, j, k] = base;
        let a = Self::corner(i, j, k, lo);
        let b = Self::corner(i, j, k, hi);
        let key = self.grid.index(a[0], a[1], a[2]) * 7 + (lo ^ hi) - 1;
        if self.edge_vertex[key] != NO_VERTEX {
            return self.edge_vertex[key];
        }
        let va = self.grid.value(a[0], a[1], a[2]);
        let vb = self.grid.value(b[0], b[1], b[2]);
        let t = if va == vb {
            0.5
        } else {
            (va / (va - vb)).clamp(0.0, 1.0)
        };
        let pa = self.grid.position(a[0], a[1], a[2]);
        let pb = self.grid.position(b[0], b[1], b[2]);
        let ga = self.grid.gradient(a[0], a[1], a[2]);
        let gb = self.grid.gradient(b[0], b[1], b[2]);
        let index = u32::try_from(self.mesh.positions.len()).unwrap_or(NO_VERTEX);
        self.mesh.positions.push(pa.lerp(pb, t));
        self.mesh.normals.push(ga.lerp(gb, t).normalize());
        self.edge_vertex[key] = index;
        index
    }

    /// Adds triangle `t`, wound so it faces the way its normals point.
    fn triangle(&mut self, t: [u32; 3]) {
        let [a, b, c] = t.map(|i| self.mesh.positions[i as usize]);
        let face = (b - a).cross(c - a);
        let [na, nb, nc] = t.map(|i| self.mesh.normals[i as usize]);
        if face.dot(na + nb + nc) < 0.0 {
            self.mesh.triangles.push([t[0], t[2], t[1]]);
        } else {
            self.mesh.triangles.push(t);
        }
    }

    /// Cuts the tetrahedron with corners `masks` (each a subset of the
    /// next) of the cube at `base`, whose field values are `values`.
    fn tetrahedron(&mut self, base: [usize; 3], masks: [usize; 4], values: [f32; 4]) {
        let inside: Vec<usize> = (0..4).filter(|&v| values[v] < 0.0).collect();
        let outside: Vec<usize> = (0..4).filter(|&v| values[v] >= 0.0).collect();
        let edge = |s: &mut Self, a: usize, b: usize| {
            let (lo, hi) = (a.min(b), a.max(b));
            s.vertex(base, masks[lo], masks[hi])
        };
        match (inside.as_slice(), outside.as_slice()) {
            ([one], others) | (others, [one]) if others.len() == 3 => {
                let t = others
                    .iter()
                    .map(|&o| edge(self, *one, o))
                    .collect::<Vec<_>>();
                self.triangle([t[0], t[1], t[2]]);
            }
            ([i1, i2], [o1, o2]) => {
                let q = [
                    edge(self, *i1, *o1),
                    edge(self, *i1, *o2),
                    edge(self, *i2, *o2),
                    edge(self, *i2, *o1),
                ];
                self.triangle([q[0], q[1], q[2]]);
                self.triangle([q[0], q[2], q[3]]);
            }
            _ => {}
        }
    }

    /// Cuts the cube whose lowest corner is (i, j, k) into its six
    /// tetrahedra and polygonises each.
    fn cube(&mut self, i: usize, j: usize, k: usize) {
        let values: [f32; 8] = std::array::from_fn(|m| {
            let [x, y, z] = Self::corner(i, j, k, m);
            self.grid.value(x, y, z)
        });
        let below = values.iter().filter(|&&v| v < 0.0).count();
        if below == 0 || below == 8 {
            return;
        }
        for [first, second] in AXIS_ORDERS {
            let one = AXIS_BITS[first];
            let two = one | AXIS_BITS[second];
            let masks = [0, one, two, 7];
            self.tetrahedron([i, j, k], masks, masks.map(|m| values[m]));
        }
    }
}

/// The surface where `grid` crosses zero, with normals from the field's
/// gradient and occlusion estimated by probing up to `occlusion_reach`
/// out along each normal.
pub fn polygonise(grid: &Grid, occlusion_reach: f32) -> Mesh {
    let [nx, ny, nz] = grid.dims;
    let mut builder = Builder {
        grid,
        mesh: Mesh::default(),
        edge_vertex: vec![NO_VERTEX; grid.values.len() * 7],
    };
    for k in 0..nz.saturating_sub(1) {
        for j in 0..ny.saturating_sub(1) {
            for i in 0..nx.saturating_sub(1) {
                builder.cube(i, j, k);
            }
        }
    }
    let mut mesh = builder.mesh;
    mesh.occlusion = mesh
        .positions
        .iter()
        .zip(&mesh.normals)
        .map(|(p, n)| grid.occlusion(*p, *n, occlusion_reach))
        .collect();
    mesh
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f32::consts::PI;

    /// How far out the tests probe for occlusion.
    const REACH: f32 = 0.34;

    /// Radius of the test sphere.
    const RADIUS: f32 = 0.8;

    /// A sphere of [`RADIUS`] sampled with `points` grid points per side.
    fn sphere_grid(points: usize) -> Grid {
        let cell = 2.0 / (points - 1) as f32;
        Grid::sample(vec3(-1.0, -1.0, -1.0), cell, [points; 3], |p| {
            p.length() - RADIUS
        })
    }

    #[test]
    fn grid_samples_and_interpolates_the_field() {
        let grid = sphere_grid(21);
        assert!((grid.value(10, 10, 10) + RADIUS).abs() < 1e-6);
        assert!((grid.value(0, 10, 10) - (1.0 - RADIUS)).abs() < 1e-6);
        let between = grid.trilinear(vec3(0.05, 0.0, 0.0));
        let expected = (grid.value(10, 10, 10) + grid.value(11, 10, 10)) / 2.0;
        assert!((between - expected).abs() < 1e-6);
        let beyond = grid.trilinear(vec3(1.5, 0.0, 0.0));
        assert!((beyond - (grid.value(20, 10, 10) + 0.5)).abs() < 1e-5);
    }

    #[test]
    fn sphere_mesh_is_closed_with_the_right_area() {
        let mesh = polygonise(&sphere_grid(33), REACH);
        assert!(!mesh.triangles.is_empty());
        assert!(mesh.is_closed(), "the sphere surface has a hole");
        let expected = 4.0 * PI * RADIUS * RADIUS;
        let error = (mesh.area() - expected).abs() / expected;
        assert!(error < 0.03, "area {} vs {expected}", mesh.area());
        for p in &mesh.positions {
            assert!(
                (p.length() - RADIUS).abs() < 0.02,
                "{p:?} is off the sphere"
            );
        }
    }

    #[test]
    fn sphere_normals_point_out_and_windings_agree() {
        let mesh = polygonise(&sphere_grid(25), REACH);
        for (p, n) in mesh.positions.iter().zip(&mesh.normals) {
            assert!(p.normalize().dot(*n) > 0.99, "{p:?} has normal {n:?}");
        }
        for t in &mesh.triangles {
            let [a, b, c] = t.map(|i| mesh.positions[i as usize]);
            let face = (b - a).cross(c - a);
            assert!(face.dot(a + b + c) > 0.0, "triangle {t:?} faces inwards");
        }
    }

    #[test]
    fn a_convex_surface_is_unoccluded_and_a_hollow_is_dark() {
        let open = polygonise(&sphere_grid(25), REACH);
        assert!(open.occlusion.iter().all(|&o| o > 0.9));
        // A sphere with a narrow hole drilled into its front, down to
        // z = 0.3.
        let cell = 2.0 / 40.0;
        let drilled = Grid::sample(vec3(-1.0, -1.0, -1.0), cell, [41; 3], |p| {
            let ball = p.length() - RADIUS;
            let hole = (p.x.hypot(p.y) - 0.15).max(0.3 - p.z);
            ball.max(-hole)
        });
        let mesh = polygonise(&drilled, REACH);
        let deepest = mesh
            .positions
            .iter()
            .zip(&mesh.occlusion)
            .filter(|(p, _)| (p.z - 0.3).abs() < 0.03 && p.x.hypot(p.y) < 0.08)
            .map(|(_, &o)| o)
            .fold(1.0f32, f32::min);
        assert!(
            deepest < 0.7,
            "the bottom of the hole has occlusion {deepest}"
        );
    }
}
