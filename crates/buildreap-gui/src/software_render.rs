//! Pure-Rust headless `egui` software triangle & font-atlas rasterizer.
//!
//! Tessellates real [`egui::FullOutput`] frames (`epaint` + `harfrust` shaped
//! English and Arabic RTL glyphs, panels, tables, hairlines, and vector icons)
//! into RGBA8 pixel buffers without requiring an X11/Wayland server or GPU.

use crate::png_writer;
use egui::epaint::{ClippedPrimitive, Mesh, Primitive, Vertex};
use egui::{Color32, Context, ImageData, Pos2, RawInput, Rect, TextureId, TexturesDelta, Ui, Vec2};
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone)]
struct SoftwareTexture {
    width: usize,
    height: usize,
    pixels: Vec<Color32>,
}

/// Persistent texture atlas store across headless `egui` frames.
#[derive(Default)]
pub struct HeadlessRenderer {
    textures: HashMap<TextureId, SoftwareTexture>,
}

impl HeadlessRenderer {
    pub fn new() -> Self {
        Self {
            textures: HashMap::new(),
        }
    }

    /// Applies `TexturesDelta` updates (full uploads, sub-rectangle patches, and frees)
    /// and clears the consumed delta queue as required by `epaint 0.38`'s `Drop` check.
    pub fn apply_textures_delta(&mut self, delta: &mut TexturesDelta) {
        for (id, deltas) in &delta.set {
            for img_delta in deltas {
                let ImageData::Color(src) = &img_delta.image;
                let [sw, sh] = src.resolution();
                let src_pixels = src.pixels();
                if let Some([ox, oy]) = img_delta.pos {
                    if let Some(dst) = self.textures.get_mut(id) {
                        let dw = dst.width;
                        let dh = dst.height;
                        for y in 0..sh {
                            let dy = oy + y;
                            if dy >= dh {
                                break;
                            }
                            for x in 0..sw {
                                let dx = ox + x;
                                if dx >= dw {
                                    break;
                                }
                                dst.pixels[dy * dw + dx] = src_pixels[y * sw + x];
                            }
                        }
                    } else {
                        self.textures.insert(
                            *id,
                            SoftwareTexture {
                                width: sw,
                                height: sh,
                                pixels: src_pixels.to_vec(),
                            },
                        );
                    }
                } else {
                    self.textures.insert(
                        *id,
                        SoftwareTexture {
                            width: sw,
                            height: sh,
                            pixels: src_pixels.to_vec(),
                        },
                    );
                }
            }
        }
        for id in &delta.free {
            self.textures.remove(id);
        }
        delta.clear();
    }

    /// Runs `passes` layout/paint frames (at least 2 passes recommended so multi-pass
    /// layouts and font atlases settle) at logical size `(logical_w, logical_h)` with
    /// `pixels_per_point`, returning `(pixel_width, pixel_height, rgba_bytes)`.
    #[allow(clippy::too_many_arguments)]
    pub fn render_frames(
        &mut self,
        ctx: &Context,
        logical_w: f32,
        logical_h: f32,
        pixels_per_point: f32,
        passes: usize,
        bg_clear: Color32,
        mut ui_fn: impl FnMut(&mut Ui),
    ) -> (u32, u32, Vec<u8>) {
        let ppp = pixels_per_point.clamp(1.0, 3.0);
        let px_w = ((logical_w * ppp).round() as u32).max(1);
        let px_h = ((logical_h * ppp).round() as u32).max(1);
        let screen_rect = Rect::from_min_size(Pos2::ZERO, Vec2::new(logical_w, logical_h));

        let total_passes = passes.max(2);
        let mut last_primitives: Vec<ClippedPrimitive> = Vec::new();

        for pass in 0..total_passes {
            let mut raw_input = RawInput {
                screen_rect: Some(screen_rect),
                time: Some(pass as f64 * 0.5),
                ..Default::default()
            };
            if let Some(vp) = raw_input.viewports.get_mut(&raw_input.viewport_id) {
                vp.native_pixels_per_point = Some(ppp);
                vp.inner_rect = Some(screen_rect);
            }

            let mut full_output = ctx.run_ui(raw_input, |ui| ui_fn(ui));
            self.apply_textures_delta(&mut full_output.textures_delta);
            if pass + 1 == total_passes {
                last_primitives = ctx.tessellate(full_output.shapes, full_output.pixels_per_point);
            }
        }

        let rgba = self.rasterize(&last_primitives, px_w, px_h, ppp, bg_clear);
        (px_w, px_h, rgba)
    }

    /// Renders a settled `egui` view directly to a PNG file on disk.
    #[allow(clippy::too_many_arguments)]
    pub fn render_to_png(
        &mut self,
        ctx: &Context,
        out_path: &Path,
        logical_w: f32,
        logical_h: f32,
        pixels_per_point: f32,
        bg_clear: Color32,
        ui_fn: impl FnMut(&mut Ui),
    ) -> Result<(u32, u32), String> {
        let (w, h, rgba) = self.render_frames(
            ctx,
            logical_w,
            logical_h,
            pixels_per_point,
            3,
            bg_clear,
            ui_fn,
        );
        png_writer::save_rgba_png(out_path, w, h, &rgba)?;
        Ok((w, h))
    }

    fn rasterize(
        &self,
        primitives: &[ClippedPrimitive],
        width: u32,
        height: u32,
        ppp: f32,
        bg_clear: Color32,
    ) -> Vec<u8> {
        let w_usize = width as usize;
        let h_usize = height as usize;
        let mut fb = vec![0u8; w_usize * h_usize * 4];
        let [cr, cg, cb, _] = bg_clear.to_array();
        for px in fb.as_chunks_mut::<4>().0 {
            *px = [cr, cg, cb, 255];
        }

        for ClippedPrimitive {
            clip_rect,
            primitive,
        } in primitives
        {
            let Primitive::Mesh(mesh) = primitive else {
                continue;
            };
            self.rasterize_mesh(&mut fb, width, height, ppp, *clip_rect, mesh);
        }

        fb
    }

    fn rasterize_mesh(
        &self,
        fb: &mut [u8],
        width: u32,
        height: u32,
        ppp: f32,
        clip_rect: Rect,
        mesh: &Mesh,
    ) {
        if mesh.indices.len() < 3 || mesh.vertices.is_empty() {
            return;
        }

        let clip_x0 = (clip_rect.min.x * ppp).floor().max(0.0) as i32;
        let clip_y0 = (clip_rect.min.y * ppp).floor().max(0.0) as i32;
        let clip_x1 = (clip_rect.max.x * ppp).ceil().min(width as f32) as i32;
        let clip_y1 = (clip_rect.max.y * ppp).ceil().min(height as f32) as i32;
        if clip_x0 >= clip_x1 || clip_y0 >= clip_y1 {
            return;
        }

        let tex = self.textures.get(&mesh.texture_id);
        let w_usize = width as usize;

        for &[i0, i1, i2] in mesh.indices.as_chunks::<3>().0 {
            let (Some(v0), Some(v1), Some(v2)) = (
                mesh.vertices.get(i0 as usize),
                mesh.vertices.get(i1 as usize),
                mesh.vertices.get(i2 as usize),
            ) else {
                continue;
            };

            let p0 = [v0.pos.x * ppp, v0.pos.y * ppp];
            let p1 = [v1.pos.x * ppp, v1.pos.y * ppp];
            let p2 = [v2.pos.x * ppp, v2.pos.y * ppp];

            let area = edge_fn(p0, p1, p2);
            if area.abs() < 1e-5 {
                continue;
            }
            let inv_area = 1.0 / area;

            let min_x = p0[0].min(p1[0]).min(p2[0]).floor() as i32;
            let max_x = p0[0].max(p1[0]).max(p2[0]).ceil() as i32;
            let min_y = p0[1].min(p1[1]).min(p2[1]).floor() as i32;
            let max_y = p0[1].max(p1[1]).max(p2[1]).ceil() as i32;

            let x0 = min_x.max(clip_x0);
            let x1 = max_x.min(clip_x1);
            let y0 = min_y.max(clip_y0);
            let y1 = max_y.min(clip_y1);
            if x0 >= x1 || y0 >= y1 {
                continue;
            }

            let c0 = vertex_rgba_f32(v0);
            let c1 = vertex_rgba_f32(v1);
            let c2 = vertex_rgba_f32(v2);

            for py in y0..y1 {
                let sample_y = py as f32 + 0.5;
                let row_offset = (py as usize) * w_usize;
                for px in x0..x1 {
                    let sample = [px as f32 + 0.5, sample_y];
                    let w0 = edge_fn(p1, p2, sample) * inv_area;
                    let w1 = edge_fn(p2, p0, sample) * inv_area;
                    let w2 = 1.0 - w0 - w1;
                    if w0 < -1e-5 || w1 < -1e-5 || w2 < -1e-5 {
                        continue;
                    }

                    let vr = (w0 * c0[0] + w1 * c1[0] + w2 * c2[0]).clamp(0.0, 1.0);
                    let vg = (w0 * c0[1] + w1 * c1[1] + w2 * c2[1]).clamp(0.0, 1.0);
                    let vb = (w0 * c0[2] + w1 * c1[2] + w2 * c2[2]).clamp(0.0, 1.0);
                    let va = (w0 * c0[3] + w1 * c1[3] + w2 * c2[3]).clamp(0.0, 1.0);

                    let [tr, tg, tb, ta] = if let Some(image) = tex {
                        let u = w0 * v0.uv.x + w1 * v1.uv.x + w2 * v2.uv.x;
                        let v = w0 * v0.uv.y + w1 * v1.uv.y + w2 * v2.uv.y;
                        sample_bilinear(image, u, v)
                    } else {
                        [1.0, 1.0, 1.0, 1.0]
                    };

                    let sr = vr * tr;
                    let sg = vg * tg;
                    let sb = vb * tb;
                    let sa = (va * ta).clamp(0.0, 1.0);
                    if sa <= 1.0 / 512.0 {
                        continue;
                    }

                    let idx = (row_offset + px as usize) * 4;
                    let one_minus_a = 1.0 - sa;
                    let dr = f32::from(fb[idx]) / 255.0;
                    let dg = f32::from(fb[idx + 1]) / 255.0;
                    let db = f32::from(fb[idx + 2]) / 255.0;

                    fb[idx] = ((sr + dr * one_minus_a).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
                    fb[idx + 1] = ((sg + dg * one_minus_a).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
                    fb[idx + 2] = ((sb + db * one_minus_a).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
                    fb[idx + 3] = 255;
                }
            }
        }
    }
}

#[inline]
fn edge_fn(a: [f32; 2], b: [f32; 2], p: [f32; 2]) -> f32 {
    (p[0] - a[0]) * (b[1] - a[1]) - (p[1] - a[1]) * (b[0] - a[0])
}

#[inline]
fn vertex_rgba_f32(v: &Vertex) -> [f32; 4] {
    let [r, g, b, a] = v.color.to_array();
    [
        f32::from(r) / 255.0,
        f32::from(g) / 255.0,
        f32::from(b) / 255.0,
        f32::from(a) / 255.0,
    ]
}

#[inline]
fn sample_bilinear(img: &SoftwareTexture, u: f32, v: f32) -> [f32; 4] {
    let w = img.width;
    let h = img.height;
    if w == 0 || h == 0 || img.pixels.is_empty() {
        return [1.0, 1.0, 1.0, 1.0];
    }
    if u <= 0.5 / (w as f32) && v <= 0.5 / (h as f32) {
        let [r, g, b, a] = img.pixels[0].to_array();
        return [
            f32::from(r) / 255.0,
            f32::from(g) / 255.0,
            f32::from(b) / 255.0,
            f32::from(a) / 255.0,
        ];
    }

    let fx = (u * w as f32 - 0.5).clamp(0.0, (w - 1) as f32);
    let fy = (v * h as f32 - 0.5).clamp(0.0, (h - 1) as f32);
    let x0 = fx.floor() as usize;
    let y0 = fy.floor() as usize;
    let x1 = (x0 + 1).min(w - 1);
    let y1 = (y0 + 1).min(h - 1);
    let tx = fx - x0 as f32;
    let ty = fy - y0 as f32;

    let p00 = img.pixels[y0 * w + x0].to_array();
    let p10 = img.pixels[y0 * w + x1].to_array();
    let p01 = img.pixels[y1 * w + x0].to_array();
    let p11 = img.pixels[y1 * w + x1].to_array();

    let mut out = [0.0f32; 4];
    for c in 0..4 {
        let top = f32::from(p00[c]) * (1.0 - tx) + f32::from(p10[c]) * tx;
        let bot = f32::from(p01[c]) * (1.0 - tx) + f32::from(p11[c]) * tx;
        out[c] = (top * (1.0 - ty) + bot * ty) / 255.0;
    }
    out
}
