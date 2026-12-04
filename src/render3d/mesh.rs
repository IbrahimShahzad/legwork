//! Indexed triangle meshes with per-vertex normals and occlusion.

use std::collections::HashMap;

use super::math::Vec3;

/// A triangle mesh. Every per-vertex list has one entry per vertex.
#[derive(Debug, Clone, Default)]
pub struct Mesh {
    /// Vertex positions.
    pub positions: Vec<Vec3>,
    /// Unit vertex normals, pointing out of the surface.
    pub normals: Vec<Vec3>,
    /// Ambient light reaching each vertex, from 0 (fully hidden) to 1
    /// (fully open).
    pub occlusion: Vec<f32>,
    /// Triangles as vertex indexes, counter-clockwise seen from outside.
    pub triangles: Vec<[u32; 3]>,
}

/// The axis-aligned box around a set of points.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bounds {
    /// The smallest coordinate on each axis.
    pub min: Vec3,
    /// The largest coordinate on each axis.
    pub max: Vec3,
}

impl Mesh {
    /// The total area of the triangles.
    pub fn area(&self) -> f32 {
        self.triangles
            .iter()
            .map(|t| {
                let [a, b, c] = t.map(|i| self.positions[i as usize]);
                (b - a).cross(c - a).length() / 2.0
            })
            .sum()
    }

    /// Whether every edge is shared by exactly two triangles, so the
    /// surface has no holes or loose flaps.
    pub fn is_closed(&self) -> bool {
        let mut uses: HashMap<(u32, u32), u32> = HashMap::new();
        for t in &self.triangles {
            for (a, b) in [(t[0], t[1]), (t[1], t[2]), (t[2], t[0])] {
                *uses.entry((a.min(b), a.max(b))).or_default() += 1;
            }
        }
        uses.values().all(|&n| n == 2)
    }

    /// The box around every vertex, or `None` for an empty mesh.
    pub fn bounds(&self) -> Option<Bounds> {
        let first = *self.positions.first()?;
        let mut b = Bounds {
            min: first,
            max: first,
        };
        for p in &self.positions {
            b.min = b.min.min(*p);
            b.max = b.max.max(*p);
        }
        Some(b)
    }

    /// The largest distance of any vertex from the vertical axis through
    /// the origin: the radius the mesh sweeps when it turns about y.
    pub fn turning_radius(&self) -> f32 {
        self.positions
            .iter()
            .map(|p| p.x.hypot(p.z))
            .fold(0.0, f32::max)
    }

    /// Moves every vertex by `offset`.
    pub fn translate(&mut self, offset: Vec3) {
        for p in &mut self.positions {
            *p = *p + offset;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render3d::math::vec3;

    /// A unit tetrahedron with outward winding.
    fn tetrahedron() -> Mesh {
        let positions = vec![
            vec3(0.0, 0.0, 0.0),
            vec3(1.0, 0.0, 0.0),
            vec3(0.0, 1.0, 0.0),
            vec3(0.0, 0.0, 1.0),
        ];
        Mesh {
            normals: vec![Vec3::ZERO; 4],
            occlusion: vec![1.0; 4],
            positions,
            triangles: vec![[0, 2, 1], [0, 1, 3], [0, 3, 2], [1, 2, 3]],
        }
    }

    #[test]
    fn tetrahedron_is_closed_with_known_area() {
        let mut mesh = tetrahedron();
        assert!(mesh.is_closed());
        let expected = 1.5 + 3f32.sqrt() / 2.0;
        assert!((mesh.area() - expected).abs() < 1e-5);
        mesh.triangles.pop();
        assert!(!mesh.is_closed(), "a missing face leaves a hole");
    }

    #[test]
    fn bounds_radius_and_translation() {
        let mut mesh = tetrahedron();
        let b = mesh.bounds().unwrap();
        assert_eq!(b.min, Vec3::ZERO);
        assert_eq!(b.max, vec3(1.0, 1.0, 1.0));
        assert!((mesh.turning_radius() - 1.0).abs() < 1e-6);
        mesh.translate(vec3(1.0, 2.0, 3.0));
        assert_eq!(mesh.bounds().unwrap().min, vec3(1.0, 2.0, 3.0));
        assert!(Mesh::default().bounds().is_none());
    }
}
