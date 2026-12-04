//! Three-component vectors and 3x3 matrices.

use std::ops::{Add, Mul, Neg, Sub};

/// A point or direction in 3D space.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Vec3 {
    /// Right.
    pub x: f32,
    /// Up.
    pub y: f32,
    /// Towards the viewer.
    pub z: f32,
}

/// Shorthand for [`Vec3`] literals.
pub const fn vec3(x: f32, y: f32, z: f32) -> Vec3 {
    Vec3 { x, y, z }
}

impl Vec3 {
    /// The zero vector.
    pub const ZERO: Vec3 = vec3(0.0, 0.0, 0.0);

    /// The dot product.
    pub fn dot(self, o: Vec3) -> f32 {
        self.x * o.x + self.y * o.y + self.z * o.z
    }

    /// The cross product, right-handed.
    pub fn cross(self, o: Vec3) -> Vec3 {
        vec3(
            self.y * o.z - self.z * o.y,
            self.z * o.x - self.x * o.z,
            self.x * o.y - self.y * o.x,
        )
    }

    /// The Euclidean length.
    pub fn length(self) -> f32 {
        self.dot(self).sqrt()
    }

    /// The vector scaled to length 1; the zero vector stays zero.
    pub fn normalize(self) -> Vec3 {
        let len = self.length();
        if len == 0.0 {
            return Vec3::ZERO;
        }
        self * (1.0 / len)
    }

    /// Component-wise absolute value.
    pub fn abs(self) -> Vec3 {
        vec3(self.x.abs(), self.y.abs(), self.z.abs())
    }

    /// Component-wise maximum.
    pub fn max(self, o: Vec3) -> Vec3 {
        vec3(self.x.max(o.x), self.y.max(o.y), self.z.max(o.z))
    }

    /// Component-wise minimum.
    pub fn min(self, o: Vec3) -> Vec3 {
        vec3(self.x.min(o.x), self.y.min(o.y), self.z.min(o.z))
    }

    /// Component-wise product.
    pub fn scale(self, o: Vec3) -> Vec3 {
        vec3(self.x * o.x, self.y * o.y, self.z * o.z)
    }

    /// The point `t` of the way from `self` to `o`.
    pub fn lerp(self, o: Vec3, t: f32) -> Vec3 {
        self + (o - self) * t
    }
}

impl Add for Vec3 {
    type Output = Vec3;

    /// Component-wise sum.
    fn add(self, o: Vec3) -> Vec3 {
        vec3(self.x + o.x, self.y + o.y, self.z + o.z)
    }
}

impl Sub for Vec3 {
    type Output = Vec3;

    /// Component-wise difference.
    fn sub(self, o: Vec3) -> Vec3 {
        vec3(self.x - o.x, self.y - o.y, self.z - o.z)
    }
}

impl Mul<f32> for Vec3 {
    type Output = Vec3;

    /// Every component times `s`.
    fn mul(self, s: f32) -> Vec3 {
        vec3(self.x * s, self.y * s, self.z * s)
    }
}

impl Neg for Vec3 {
    type Output = Vec3;

    /// The opposite direction.
    fn neg(self) -> Vec3 {
        vec3(-self.x, -self.y, -self.z)
    }
}

/// A 3x3 matrix in row-major order, used for rotations.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Mat3 {
    /// The three rows.
    pub rows: [Vec3; 3],
}

impl Mat3 {
    /// The identity matrix.
    pub const IDENTITY: Mat3 = Mat3 {
        rows: [
            vec3(1.0, 0.0, 0.0),
            vec3(0.0, 1.0, 0.0),
            vec3(0.0, 0.0, 1.0),
        ],
    };

    /// Rotation by `angle` radians about the vertical (y) axis; positive
    /// turns x towards -z, as seen from above.
    pub fn rotation_y(angle: f32) -> Mat3 {
        let (sin, cos) = angle.sin_cos();
        Mat3 {
            rows: [
                vec3(cos, 0.0, sin),
                vec3(0.0, 1.0, 0.0),
                vec3(-sin, 0.0, cos),
            ],
        }
    }

    /// Rotation by `angle` radians about the horizontal (x) axis; positive
    /// turns y towards z, tipping the top towards the viewer.
    pub fn rotation_x(angle: f32) -> Mat3 {
        let (sin, cos) = angle.sin_cos();
        Mat3 {
            rows: [
                vec3(1.0, 0.0, 0.0),
                vec3(0.0, cos, -sin),
                vec3(0.0, sin, cos),
            ],
        }
    }

    /// The matrix with rows and columns swapped; the inverse of a rotation.
    pub fn transpose(self) -> Mat3 {
        let [a, b, c] = self.rows;
        Mat3 {
            rows: [
                vec3(a.x, b.x, c.x),
                vec3(a.y, b.y, c.y),
                vec3(a.z, b.z, c.z),
            ],
        }
    }

    /// The matrix applied to `v`.
    pub fn apply(self, v: Vec3) -> Vec3 {
        let [a, b, c] = self.rows;
        vec3(a.dot(v), b.dot(v), c.dot(v))
    }
}

impl Mul for Mat3 {
    type Output = Mat3;

    /// The product `self * o`: applying `o` first, then `self`.
    fn mul(self, o: Mat3) -> Mat3 {
        let columns = o.transpose().rows;
        Mat3 {
            rows: self.rows.map(|row| {
                vec3(
                    row.dot(columns[0]),
                    row.dot(columns[1]),
                    row.dot(columns[2]),
                )
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f32::consts::FRAC_PI_2;

    /// Tolerance for float comparisons.
    const EPS: f32 = 1e-5;

    /// Whether `a` and `b` are the same point within [`EPS`].
    fn close(a: Vec3, b: Vec3) -> bool {
        (a - b).length() < EPS
    }

    #[test]
    fn vector_arithmetic() {
        let a = vec3(1.0, 2.0, 3.0);
        let b = vec3(4.0, -5.0, 6.0);
        assert_eq!(a + b, vec3(5.0, -3.0, 9.0));
        assert_eq!(a - b, vec3(-3.0, 7.0, -3.0));
        assert_eq!(a * 2.0, vec3(2.0, 4.0, 6.0));
        assert_eq!(-a, vec3(-1.0, -2.0, -3.0));
        assert_eq!(a.dot(b), 12.0);
        assert_eq!(a.scale(b), vec3(4.0, -10.0, 18.0));
        assert_eq!(b.abs(), vec3(4.0, 5.0, 6.0));
        assert_eq!(a.max(b), vec3(4.0, 2.0, 6.0));
        assert_eq!(a.min(b), vec3(1.0, -5.0, 3.0));
        assert_eq!(a.lerp(b, 0.5), vec3(2.5, -1.5, 4.5));
    }

    #[test]
    fn cross_product_is_right_handed() {
        let x = vec3(1.0, 0.0, 0.0);
        let y = vec3(0.0, 1.0, 0.0);
        assert_eq!(x.cross(y), vec3(0.0, 0.0, 1.0));
        assert_eq!(y.cross(x), vec3(0.0, 0.0, -1.0));
    }

    #[test]
    fn normalize_gives_unit_length_and_keeps_zero() {
        let n = vec3(3.0, 0.0, 4.0).normalize();
        assert!((n.length() - 1.0).abs() < EPS);
        assert!(close(n, vec3(0.6, 0.0, 0.8)));
        assert_eq!(Vec3::ZERO.normalize(), Vec3::ZERO);
    }

    #[test]
    fn rotation_about_y_turns_x_towards_minus_z() {
        let r = Mat3::rotation_y(FRAC_PI_2);
        assert!(close(r.apply(vec3(1.0, 0.0, 0.0)), vec3(0.0, 0.0, -1.0)));
        assert!(close(r.apply(vec3(0.0, 1.0, 0.0)), vec3(0.0, 1.0, 0.0)));
        assert!(close(r.apply(vec3(0.0, 0.0, 1.0)), vec3(1.0, 0.0, 0.0)));
    }

    #[test]
    fn rotation_about_x_turns_y_towards_z() {
        let r = Mat3::rotation_x(FRAC_PI_2);
        assert!(close(r.apply(vec3(0.0, 1.0, 0.0)), vec3(0.0, 0.0, 1.0)));
        assert!(close(r.apply(vec3(1.0, 0.0, 0.0)), vec3(1.0, 0.0, 0.0)));
    }

    #[test]
    fn matrix_product_composes_and_transpose_inverts() {
        let a = Mat3::rotation_y(0.3);
        let b = Mat3::rotation_y(0.4);
        let ab = a * b;
        let v = vec3(0.2, -1.0, 0.7);
        assert!(close(ab.apply(v), Mat3::rotation_y(0.7).apply(v)));
        assert!(close(ab.apply(v), a.apply(b.apply(v))));
        let back = a.transpose() * a;
        for (row, unit) in back.rows.iter().zip(Mat3::IDENTITY.rows) {
            assert!(close(*row, unit));
        }
        assert_eq!(Mat3::IDENTITY.apply(v), v);
    }
}
