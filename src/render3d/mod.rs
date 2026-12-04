//! A small software 3D renderer: vector and matrix math, triangle meshes,
//! polygonising a signed distance field, and a depth-buffered rasterizer
//! with diffuse, specular and rim lighting.
//!
//! It draws into a pixel buffer that the terminal shows as half-block
//! cells, two pixels per cell.

pub mod marching;
pub mod math;
pub mod mesh;
pub mod raster;
