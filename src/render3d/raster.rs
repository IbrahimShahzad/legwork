//! Perspective projection, a depth-buffered triangle rasterizer and
//! per-pixel lighting.
//!
//! Rasterizing fills a geometry buffer (depth, normal and occlusion per
//! pixel); lighting then runs once per visible pixel.

use super::math::{vec3, Mat3, Vec3};
use super::mesh::Mesh;

/// A pinhole camera on the +z axis looking at the origin, with y up on
/// screen and pixel rows growing downwards.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Camera {
    /// Distance from the camera to the origin.
    pub distance: f32,
    /// Focal length in pixels: how many pixels one unit spans at depth 1.
    pub focal: f32,
    /// The pixel column the origin projects to.
    pub center_x: f32,
    /// The pixel row the origin projects to.
    pub center_y: f32,
}

impl Camera {
    /// The pixel position of `p` and its depth: x and y in pixels, z the
    /// distance in front of the camera.
    pub fn project(&self, p: Vec3) -> Vec3 {
        let depth = self.distance - p.z;
        let scale = self.focal / depth;
        vec3(
            self.center_x + p.x * scale,
            self.center_y - p.y * scale,
            depth,
        )
    }

    /// A camera at `distance` that keeps an object turning about the y
    /// axis inside a `width` by `height` pixel image at every angle. The
    /// object reaches `radius` from the axis and spans `bottom` to `top`
    /// in y; it is centred in the image.
    pub fn fit(
        distance: f32,
        radius: f32,
        bottom: f32,
        top: f32,
        width: usize,
        height: usize,
    ) -> Camera {
        let (half_w, half_h) = (width as f32 / 2.0, height as f32 / 2.0);
        // The nearest any point gets while turning; it looks the biggest.
        let nearest = (distance - radius).max(f32::EPSILON);
        let middle = (top + bottom) / 2.0;
        // The centre row is where y = middle lands at depth `distance`;
        // the top and bottom are farthest from it when nearest.
        let up = top / nearest - middle / distance;
        let down = middle / distance - bottom / nearest;
        let mut focal = f32::INFINITY;
        if radius > 0.0 {
            focal = focal.min(half_w * nearest / radius);
        }
        for reach in [up, down] {
            if reach > 0.0 {
                focal = focal.min(half_h / reach);
            }
        }
        if !focal.is_finite() {
            focal = 0.0;
        }
        Camera {
            distance,
            focal,
            center_x: half_w,
            center_y: half_h + focal * middle / distance,
        }
    }
}

/// One projected vertex, ready to fill.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RasterVertex {
    /// Pixel column.
    pub x: f32,
    /// Pixel row.
    pub y: f32,
    /// Distance from the camera; smaller is nearer.
    pub depth: f32,
    /// Unit normal in camera space.
    pub normal: Vec3,
    /// Ambient light reaching the vertex, 0 to 1.
    pub occlusion: f32,
}

/// What the rasterizer knows about each pixel: the nearest surface's
/// depth, normal and occlusion. `depth` is infinite where nothing was hit.
#[derive(Debug, Clone)]
pub struct GBuffer {
    /// Width in pixels.
    pub width: usize,
    /// Height in pixels.
    pub height: usize,
    /// Depth of the nearest surface per pixel, row by row.
    pub depth: Vec<f32>,
    /// Camera-space normal of the nearest surface per pixel.
    pub normal: Vec<Vec3>,
    /// Occlusion of the nearest surface per pixel.
    pub occlusion: Vec<f32>,
    /// Depth of the next surface behind the nearest one, infinite where
    /// there is none: the far side, seen through.
    pub back_depth: Vec<f32>,
    /// Camera-space normal of that far surface.
    pub back_normal: Vec<Vec3>,
}

impl GBuffer {
    /// An empty buffer of `width` by `height` pixels.
    pub fn new(width: usize, height: usize) -> GBuffer {
        let n = width * height;
        GBuffer {
            width,
            height,
            depth: vec![f32::INFINITY; n],
            normal: vec![Vec3::ZERO; n],
            occlusion: vec![0.0; n],
            back_depth: vec![f32::INFINITY; n],
            back_normal: vec![Vec3::ZERO; n],
        }
    }

    /// Whether any surface covers pixel (x, y).
    pub fn is_hit(&self, x: usize, y: usize) -> bool {
        x < self.width && y < self.height && self.depth[y * self.width + x].is_finite()
    }

    /// Fills the pixels whose centres lie inside the triangle. The nearest
    /// surface at each pixel is kept in front and the next one behind it
    /// in the back layer; depth, normal and occlusion are interpolated
    /// across the triangle.
    pub fn fill_triangle(&mut self, v: [RasterVertex; 3]) {
        let area = edge(&v[0], &v[1], v[2].x, v[2].y);
        if area.abs() < f32::EPSILON {
            return;
        }
        let inv_area = 1.0 / area;
        let (x0, x1) = pixel_span(v.map(|p| p.x), self.width);
        let (y0, y1) = pixel_span(v.map(|p| p.y), self.height);
        for y in y0..y1 {
            let py = y as f32 + 0.5;
            for x in x0..x1 {
                let px = x as f32 + 0.5;
                let w0 = edge(&v[1], &v[2], px, py) * inv_area;
                let w1 = edge(&v[2], &v[0], px, py) * inv_area;
                let w2 = edge(&v[0], &v[1], px, py) * inv_area;
                if w0 < 0.0 || w1 < 0.0 || w2 < 0.0 {
                    continue;
                }
                let i = y * self.width + x;
                let depth = w0 * v[0].depth + w1 * v[1].depth + w2 * v[2].depth;
                let normal = v[0].normal * w0 + v[1].normal * w1 + v[2].normal * w2;
                let front = self.depth[i];
                if depth < front {
                    if front.is_finite() && front > depth * (1.0 + LAYER_GAP) {
                        self.back_depth[i] = front;
                        self.back_normal[i] = self.normal[i];
                    }
                    self.depth[i] = depth;
                    self.normal[i] = normal;
                    self.occlusion[i] =
                        w0 * v[0].occlusion + w1 * v[1].occlusion + w2 * v[2].occlusion;
                } else if depth > front * (1.0 + LAYER_GAP) && depth < self.back_depth[i] {
                    self.back_depth[i] = depth;
                    self.back_normal[i] = normal;
                }
            }
        }
    }
}

/// Draws `mesh`, turned by `rotation`, into `buffer` as seen by `camera`.
/// Triangles facing away are drawn too, so the far side reaches the back
/// layer.
pub fn rasterize(mesh: &Mesh, rotation: Mat3, camera: &Camera, buffer: &mut GBuffer) {
    let turned: Vec<Vec3> = mesh.positions.iter().map(|p| rotation.apply(*p)).collect();
    let projected: Vec<RasterVertex> = turned
        .iter()
        .zip(&mesh.normals)
        .zip(&mesh.occlusion)
        .map(|((p, n), &occlusion)| {
            let s = camera.project(*p);
            RasterVertex {
                x: s.x,
                y: s.y,
                depth: s.z,
                normal: rotation.apply(*n),
                occlusion,
            }
        })
        .collect();
    for t in &mesh.triangles {
        let v = t.map(|i| projected[i as usize]);
        if v.iter().any(|p| p.depth <= 0.0) {
            continue;
        }
        buffer.fill_triangle(v);
    }
}

/// How much deeper, as a share of depth, a surface must be to count as a
/// separate layer rather than the same surface met again along a shared
/// triangle edge.
const LAYER_GAP: f32 = 1e-3;
/// How far, in pixels, edge detection looks for a depth step, so rims
/// with a rounded lip still give a continuous bright line.
const EDGE_REACH: isize = 2;

/// Twice the signed area of triangle (a, b, p); positive when p is to the
/// left of a to b, with rows growing downwards.
fn edge(a: &RasterVertex, b: &RasterVertex, px: f32, py: f32) -> f32 {
    (b.x - a.x) * (py - a.y) - (b.y - a.y) * (px - a.x)
}

/// The pixel indexes from the first to one past the last whose centres the
/// coordinates `c` can reach, clipped to `0..size`.
fn pixel_span(c: [f32; 3], size: usize) -> (usize, usize) {
    let lo = c[0].min(c[1]).min(c[2]);
    let hi = c[0].max(c[1]).max(c[2]);
    let first = (lo - 0.5).ceil().max(0.0);
    let last = (hi - 0.5).floor() + 1.0;
    let end = last.clamp(0.0, size as f32);
    (first.min(end) as usize, end as usize)
}

/// Light set-up for [`shade`]. Directions point from the surface towards
/// the light, in camera space.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Lighting {
    /// The main light.
    pub key: Vec3,
    /// Strength of the main light's diffuse term.
    pub key_strength: f32,
    /// A weaker light from the other side, so shadows keep some shape.
    pub fill: Vec3,
    /// Strength of the fill light's diffuse term.
    pub fill_strength: f32,
    /// Light reaching every surface, scaled by its occlusion.
    pub ambient: f32,
    /// Strength of the main light's highlight.
    pub specular: f32,
    /// Sharpness of the highlight; higher is tighter.
    pub shininess: f32,
    /// Strength of the glow along edges that turn away from the camera.
    pub rim: f32,
}

impl Default for Lighting {
    /// Key light from the upper left front, a soft fill from the right, a
    /// little ambient, a dull highlight and a faint rim.
    fn default() -> Lighting {
        Lighting {
            key: vec3(-0.7, 0.55, 0.6).normalize(),
            key_strength: 0.75,
            fill: vec3(0.7, -0.1, 0.4).normalize(),
            fill_strength: 0.16,
            ambient: 0.16,
            specular: 0.12,
            shininess: 20.0,
            rim: 0.16,
        }
    }
}

/// Light set-up for [`shade_hologram`]: a glow rather than solid bone.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Hologram {
    /// Direction towards the light, in camera space.
    pub key: Vec3,
    /// Glow every surface has.
    pub base: f32,
    /// Strength of the light's diffuse term.
    pub diffuse: f32,
    /// Strength of the fresnel glow where a surface turns edge-on.
    pub rim: f32,
    /// Extra glow on silhouettes and depth steps.
    pub edge: f32,
    /// Share of the far side's glow that shows through.
    pub far: f32,
    /// The depth step, in scene units, that makes a rim: a pixel whose
    /// neighbour lies this much further back than its slope predicts.
    pub edge_step: f32,
}

impl Default for Hologram {
    /// A soft light from the upper front left, strong rims so curved
    /// surfaces read round, the far side at 30%.
    fn default() -> Hologram {
        Hologram {
            key: vec3(-0.6, 0.35, 0.7).normalize(),
            base: 0.1,
            diffuse: 0.35,
            rim: 0.95,
            edge: 0.6,
            far: 0.3,
            edge_step: 0.8,
        }
    }
}

/// The glow of every pixel of `buffer`, row by row, or `None` where no
/// surface was hit. Values run from 0 up to about 1.5.
pub fn shade_hologram(buffer: &GBuffer, hologram: &Hologram) -> Vec<Option<f32>> {
    let (w, h) = (buffer.width, buffer.height);
    let fresnel = |n: Vec3| (1.0 - n.normalize().z.abs()).powi(2);
    (0..w * h)
        .map(|i| {
            let depth = buffer.depth[i];
            if !depth.is_finite() {
                return None;
            }
            let n = buffer.normal[i].normalize();
            let lit = hologram.base + hologram.diffuse * n.dot(hologram.key).max(0.0);
            let open = buffer.occlusion[i];
            // Hollows go dark: occlusion counts twice on the direct light.
            // Inside a cavity the walls stop glowing and the far side
            // does not show through, so the hole reads as a hole.
            let cavity = open * open;
            let front = (lit + hologram.rim * fresnel(n)) * cavity;
            let far = if buffer.back_depth[i].is_finite() {
                hologram.far
                    * cavity
                    * (hologram.base + hologram.rim * fresnel(buffer.back_normal[i]))
            } else {
                0.0
            };
            let edge = if is_edge(buffer, i % w, i / w, hologram.edge_step) {
                hologram.edge
            } else {
                0.0
            };
            Some(front + far + edge)
        })
        .collect()
}

/// Whether pixel (x, y) is on a silhouette or a rim. Looking up to
/// [`EDGE_REACH`] pixels away in eight directions, it is an edge when the
/// pixel there is empty, or lies further back than the slope from the
/// opposite side predicts by more than `step`, as an
/// orbit's floor does behind its rim. Smooth slopes, however steep, are
/// not edges.
fn is_edge(buffer: &GBuffer, x: usize, y: usize, step: f32) -> bool {
    let (w, h) = (buffer.width as isize, buffer.height as isize);
    let at = |x: isize, y: isize| -> Option<f32> {
        if x < 0 || y < 0 || x >= w || y >= h {
            return None;
        }
        Some(buffer.depth[y as usize * buffer.width + x as usize]).filter(|d| d.is_finite())
    };
    let (x, y) = (x as isize, y as isize);
    let Some(depth) = at(x, y) else {
        return false;
    };
    (1..=EDGE_REACH).any(|r| {
        [
            (-1, 0),
            (1, 0),
            (0, -1),
            (0, 1),
            (-1, -1),
            (1, 1),
            (-1, 1),
            (1, -1),
        ]
        .iter()
        .any(|&(dx, dy)| {
            let Some(ahead) = at(x + dx * r, y + dy * r) else {
                return true;
            };
            let behind = at(x - dx * r, y - dy * r).unwrap_or(depth);
            ahead - depth - (depth - behind) > step
        })
    })
}

/// The brightness of every pixel of `buffer` from 0 to 1, row by row, or
/// `None` where no surface was hit.
pub fn shade(buffer: &GBuffer, lighting: &Lighting) -> Vec<Option<f32>> {
    let towards_viewer = vec3(0.0, 0.0, 1.0);
    let half_way = (lighting.key + towards_viewer).normalize();
    buffer
        .depth
        .iter()
        .zip(&buffer.normal)
        .zip(&buffer.occlusion)
        .map(|((depth, normal), &open)| {
            if !depth.is_finite() {
                return None;
            }
            let n = normal.normalize();
            let key = n.dot(lighting.key).max(0.0) * lighting.key_strength;
            let fill = n.dot(lighting.fill).max(0.0) * lighting.fill_strength;
            let facing = n.dot(towards_viewer).max(0.0);
            let shine = n.dot(half_way).max(0.0).powf(lighting.shininess) * lighting.specular;
            let rim = (1.0 - facing).powi(3) * lighting.rim;
            // Occlusion darkens direct light a little less than ambient
            // light: a hollow facing the light still catches some of it.
            let direct = (key + fill) * (0.15 + 0.85 * open);
            let brightness = open * lighting.ambient + direct + (shine + rim) * open;
            Some(brightness.clamp(0.0, 1.0))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render3d::marching::{polygonise, Grid};

    /// A camera at distance 5 with its centre at pixel (20, 15).
    fn camera() -> Camera {
        Camera {
            distance: 5.0,
            focal: 40.0,
            center_x: 20.0,
            center_y: 15.0,
        }
    }

    /// A triangle facing the camera at one depth and occlusion.
    fn flat(x: [f32; 3], y: [f32; 3], depth: f32, occlusion: f32) -> [RasterVertex; 3] {
        std::array::from_fn(|i| RasterVertex {
            x: x[i],
            y: y[i],
            depth,
            normal: vec3(0.0, 0.0, 1.0),
            occlusion,
        })
    }

    #[test]
    fn projection_puts_the_origin_at_the_centre() {
        let cam = camera();
        let p = cam.project(Vec3::ZERO);
        assert_eq!((p.x, p.y, p.z), (20.0, 15.0, 5.0));
        let up = cam.project(vec3(0.0, 1.0, 0.0));
        assert!(up.y < 15.0, "up is towards the top row");
        let right = cam.project(vec3(1.0, 0.0, 0.0));
        assert_eq!(right.x, 20.0 + 40.0 / 5.0);
        let near = cam.project(vec3(1.0, 0.0, 1.0));
        assert!(near.x > right.x, "nearer things look bigger");
        assert_eq!(near.z, 4.0);
    }

    #[test]
    fn fitted_camera_keeps_a_turning_object_inside() {
        let cam = Camera::fit(6.0, 1.0, -2.0, 1.0, 80, 160);
        for angle in 0..16 {
            let a = angle as f32 * std::f32::consts::TAU / 16.0;
            for y in [-2.0, 1.0] {
                let p = cam.project(vec3(a.cos(), y, a.sin()));
                assert!(p.x >= 0.0 && p.x <= 80.0, "{p:?}");
                assert!(p.y >= 0.0 && p.y <= 160.0, "{p:?}");
            }
        }
        let wide = cam.project(vec3(1.0, 0.0, 0.0)).x - cam.center_x;
        assert!(wide > 25.0, "the fit uses most of the width: {wide}");
    }

    #[test]
    fn depth_test_keeps_the_nearer_triangle_in_either_order() {
        let x = [0.0, 10.0, 0.0];
        let y = [0.0, 0.0, 10.0];
        let near = flat(x, y, 2.0, 0.25);
        let far = flat(x, y, 3.0, 0.75);
        for order in [[near, far], [far, near]] {
            let mut buf = GBuffer::new(10, 10);
            for t in order {
                buf.fill_triangle(t);
            }
            assert!(buf.is_hit(1, 1));
            assert!((buf.occlusion[10 + 1] - 0.25).abs() < 1e-5);
            assert!((buf.depth[10 + 1] - 2.0).abs() < 1e-5);
            assert!(
                (buf.back_depth[10 + 1] - 3.0).abs() < 1e-5,
                "the far one is kept behind"
            );
            assert!(!buf.is_hit(9, 9), "outside the triangle stays empty");
        }
    }

    #[test]
    fn the_far_side_adds_light_where_it_overlaps() {
        let mut buf = GBuffer::new(10, 10);
        // A front surface over the whole buffer, and a far surface, facing
        // away, behind its left half only.
        let full = [[0.0, 20.0, 0.0], [0.0, 0.0, 20.0]];
        buf.fill_triangle(flat(full[0], full[1], 2.0, 1.0));
        let mut far = flat([0.0, 5.0, 0.0], [0.0, 0.0, 20.0], 4.0, 1.0);
        for v in &mut far {
            v.normal = vec3(0.0, 0.0, -1.0);
        }
        buf.fill_triangle(far);
        let light = shade_hologram(&buf, &Hologram::default());
        let at = |x: usize, y: usize| light[y * 10 + x].unwrap();
        assert!(at(1, 1) > at(8, 1), "{} vs {}", at(1, 1), at(8, 1));
    }

    #[test]
    fn a_hologram_sphere_glows_at_its_rim() {
        let grid = Grid::sample(vec3(-1.0, -1.0, -1.0), 2.0 / 24.0, [25; 3], |p| {
            p.length() - 0.8
        });
        let mesh = polygonise(&grid, 0.3);
        let cam = Camera::fit(5.0, 0.8, -0.8, 0.8, 40, 40);
        let mut buf = GBuffer::new(40, 40);
        rasterize(&mesh, Mat3::IDENTITY, &cam, &mut buf);
        let light = shade_hologram(&buf, &Hologram::default());
        let centre = light[20 * 40 + 20].unwrap();
        let rim = (0..40).find_map(|x| light[20 * 40 + x]).unwrap();
        assert!(rim > centre, "rim {rim} vs centre {centre}");
        assert!(light[0].is_none());
    }

    #[test]
    fn either_winding_fills_and_attributes_interpolate() {
        let mut buf = GBuffer::new(10, 10);
        let mut v = flat([0.0, 0.0, 10.0], [0.0, 10.0, 0.0], 1.0, 0.0);
        v[2].occlusion = 1.0;
        v[2].depth = 3.0;
        buf.fill_triangle(v);
        let i = 2 * 10 + 5;
        assert!(buf.is_hit(5, 2));
        assert!((buf.occlusion[i] - 0.55).abs() < 1e-5);
        assert!((buf.depth[i] - 2.1).abs() < 1e-5);
    }

    #[test]
    fn a_rendered_sphere_is_round_and_lit_from_the_upper_left() {
        let grid = Grid::sample(vec3(-1.0, -1.0, -1.0), 2.0 / 24.0, [25; 3], |p| {
            p.length() - 0.8
        });
        let mesh = polygonise(&grid, 0.3);
        let cam = Camera::fit(5.0, 0.8, -0.8, 0.8, 40, 40);
        let mut buf = GBuffer::new(40, 40);
        rasterize(&mesh, Mat3::IDENTITY, &cam, &mut buf);
        assert!(buf.is_hit(20, 20));
        assert!(!buf.is_hit(1, 1), "the corner is outside the sphere");
        let lit = shade(&buf, &Lighting::default());
        let at = |x: usize, y: usize| lit[y * 40 + x].unwrap();
        assert!(at(13, 13) > at(27, 27), "upper left is brighter");
        assert!(lit[0].is_none());
        assert!(lit.iter().flatten().all(|b| (0.0..=1.0).contains(b)));
    }
}
