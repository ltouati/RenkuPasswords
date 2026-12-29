// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Crisp 4×4 supersampled anti-aliased icons for RenkuPasswords:
//! 2×2 glossy category tiles, BeOS golden folders, search, eye toggle,
//! trash, lock, service badges, and live TOTP countdown ring.

#![forbid(unsafe_code)]

use gpui::ImageSource;
use renku_kit::{AaCanvas, aa_cache_key, cached_aa_image};
use std::f32::consts::PI;

const ICON_TAG: u32 = 0x5250_5701;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PwIcon {
    CategoryAll,
    CategoryTotp,
    CategorySsh,
    CategoryApi,
    BeosFolder,
    Trash,
    Search,
    EyeOpen,
    EyeClosed,
    LockClosed,
    LockOpen,
    ServiceBadge { brand: ServiceBrand },
    TotpRing { remaining_bucket: u8, color_rgb: u32, track_rgb: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceBrand {
    GitHub,
    Cloudflare,
    Fastmail,
    Apple,
    Aws,
    SshTerminal,
    ApiBolt,
    Generic { bg_rgb: u32 },
}

impl ServiceBrand {
    pub fn classify(title: &str, url: &str, is_ssh: bool, is_api: bool) -> Self {
        let low = format!("{} {}", title.to_ascii_lowercase(), url.to_ascii_lowercase());
        if low.contains("github") {
            Self::GitHub
        } else if low.contains("cloudflare") {
            Self::Cloudflare
        } else if low.contains("fastmail") || low.contains("mail") {
            Self::Fastmail
        } else if low.contains("apple") || low.contains("icloud") {
            Self::Apple
        } else if low.contains("aws") || low.contains("amazon") {
            Self::Aws
        } else if is_ssh || low.contains("ssh") || low.contains("macbook") {
            Self::SshTerminal
        } else if is_api || low.contains("token") || low.contains("api") {
            Self::ApiBolt
        } else {
            const PALETTE: [u32; 6] = [
                0x2B7DE9, 0x1FA29A, 0x5E6AD2, 0xD97706, 0x059669, 0x7C3AED,
            ];
            let hash = title
                .bytes()
                .fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(u32::from(b)));
            Self::Generic {
                bg_rgb: PALETTE[(hash as usize) % PALETTE.len()],
            }
        }
    }
}

pub fn pw_icon_image(icon: PwIcon, size_px: u32, fg_rgb: u32) -> ImageSource {
    let sz = size_px.clamp(12, 64);
    let key = aa_cache_key(ICON_TAG, &(icon, sz, fg_rgb));
    ImageSource::Render(cached_aa_image(key, move || render_icon(icon, sz, fg_rgb)))
}

fn render_icon(icon: PwIcon, sz: u32, fg: u32) -> AaCanvas {
    let mut c = AaCanvas::new(sz, sz, 0x000000, 0);
    let s = sz as f32;
    let cx = s * 0.5;
    let cy = s * 0.5;

    match icon {
        PwIcon::CategoryAll => {
            draw_rounded_badge(&mut c, s, 0x3B96FF, 0x1D6CE0);
            // White key glyph
            c.stroke_circle_directional(s * 0.36, s * 0.42, s * 0.10, s * 0.18, 0xFFFFFF, 0xFFFFFF);
            c.stroke_line(s * 0.47, s * 0.51, s * 0.72, s * 0.74, s * 0.10, 0xFFFFFF);
            c.stroke_line(s * 0.62, s * 0.64, s * 0.54, s * 0.73, s * 0.08, 0xFFFFFF);
            c.stroke_line(s * 0.70, s * 0.72, s * 0.63, s * 0.80, s * 0.08, 0xFFFFFF);
        }
        PwIcon::CategoryTotp => {
            draw_rounded_badge(&mut c, s, 0x2DC7B9, 0x148F84);
            // Shield + keyhole
            c.fill_triangle((cx, s * 0.20), (s * 0.24, s * 0.34), (s * 0.76, s * 0.34), 0xFFFFFF);
            c.fill_triangle((s * 0.24, s * 0.34), (s * 0.76, s * 0.34), (cx, s * 0.82), 0xFFFFFF);
            c.fill_circle(cx, s * 0.46, s * 0.08, 0x148F84);
            c.stroke_line(cx, s * 0.50, cx, s * 0.63, s * 0.07, 0x148F84);
        }
        PwIcon::CategorySsh => {
            draw_rounded_badge(&mut c, s, 0x8E98A6, 0x5A6472);
            // Minimal key / terminal glyph
            c.stroke_circle_directional(s * 0.35, cy, s * 0.09, s * 0.17, 0xFFFFFF, 0xFFFFFF);
            c.stroke_line(s * 0.48, cy, s * 0.76, cy, s * 0.09, 0xFFFFFF);
            c.stroke_line(s * 0.66, cy, s * 0.66, s * 0.63, s * 0.08, 0xFFFFFF);
            c.stroke_line(s * 0.74, cy, s * 0.74, s * 0.60, s * 0.08, 0xFFFFFF);
        }
        PwIcon::CategoryApi => {
            draw_rounded_badge(&mut c, s, 0xFFCA42, 0xE29214);
            // Crisp white lightning bolt
            c.fill_triangle((s * 0.56, s * 0.18), (s * 0.30, s * 0.54), (s * 0.54, s * 0.54), 0xFFFFFF);
            c.fill_triangle((s * 0.46, s * 0.46), (s * 0.70, s * 0.46), (s * 0.44, s * 0.82), 0xFFFFFF);
        }
        PwIcon::BeosFolder => {
            // Warm BeOS golden-yellow folder icon
            let dark = 0x8F6B20;
            let gold = 0xF7C948;
            let top = 0xFFE38A;
            c.stroke_line(s * 0.16, s * 0.30, s * 0.42, s * 0.30, s * 0.14, top);
            c.stroke_line(s * 0.16, s * 0.46, s * 0.84, s * 0.46, s * 0.34, gold);
            c.stroke_line(s * 0.14, s * 0.74, s * 0.86, s * 0.74, s * 0.10, dark);
            c.stroke_line(s * 0.16, s * 0.36, s * 0.84, s * 0.36, s * 0.06, dark);
        }
        PwIcon::Trash => {
            let sw = (s * 0.09).max(1.2);
            c.stroke_line(s * 0.22, s * 0.28, s * 0.78, s * 0.28, sw, fg);
            c.stroke_line(s * 0.38, s * 0.20, s * 0.62, s * 0.20, sw, fg);
            c.stroke_line(s * 0.28, s * 0.28, s * 0.33, s * 0.82, sw, fg);
            c.stroke_line(s * 0.72, s * 0.28, s * 0.67, s * 0.82, sw, fg);
            c.stroke_line(s * 0.33, s * 0.82, s * 0.67, s * 0.82, sw, fg);
            c.stroke_line(s * 0.44, s * 0.40, s * 0.45, s * 0.72, sw * 0.8, fg);
            c.stroke_line(s * 0.56, s * 0.40, s * 0.55, s * 0.72, sw * 0.8, fg);
        }
        PwIcon::Search => {
            let sw = (s * 0.11).max(1.3);
            c.stroke_circle_directional(s * 0.43, s * 0.43, (s * 0.25 - sw * 0.5).max(1.0), s * 0.25 + sw * 0.5, fg, fg);
            c.stroke_line(s * 0.62, s * 0.62, s * 0.84, s * 0.84, sw * 1.1, fg);
        }
        PwIcon::EyeOpen => {
            let sw = (s * 0.10).max(1.2);
            draw_arc(&mut c, (cx, s * 0.72), s * 0.42, (-PI * 0.78, -PI * 0.22), sw, fg);
            draw_arc(&mut c, (cx, s * 0.28), s * 0.42, (PI * 0.22, PI * 0.78), sw, fg);
            c.fill_circle(cx, cy, s * 0.13, fg);
        }
        PwIcon::EyeClosed => {
            let sw = (s * 0.10).max(1.2);
            draw_arc(&mut c, (cx, s * 0.72), s * 0.42, (-PI * 0.78, -PI * 0.22), sw, fg);
            draw_arc(&mut c, (cx, s * 0.28), s * 0.42, (PI * 0.22, PI * 0.78), sw, fg);
            c.stroke_line(s * 0.20, s * 0.80, s * 0.80, s * 0.20, sw * 1.1, fg);
        }
        PwIcon::LockClosed => {
            let sw = (s * 0.11).max(1.3);
            draw_arc(&mut c, (cx, s * 0.40), s * 0.20, (-PI, 0.0), sw, fg);
            c.stroke_line(s * 0.26, s * 0.64, s * 0.74, s * 0.64, s * 0.34, fg);
        }
        PwIcon::LockOpen => {
            let sw = (s * 0.11).max(1.3);
            draw_arc(&mut c, (cx + s * 0.10, s * 0.34), s * 0.20, (-PI, -PI * 0.15), sw, fg);
            c.stroke_line(s * 0.26, s * 0.66, s * 0.74, s * 0.66, s * 0.34, fg);
        }
        PwIcon::ServiceBadge { brand } => match brand {
            ServiceBrand::GitHub => {
                draw_rounded_badge(&mut c, s, 0x2F3640, 0x1A1F26);
                c.fill_circle(cx, cy + s * 0.02, s * 0.26, 0xFFFFFF);
                c.fill_circle(cx, cy + s * 0.16, s * 0.12, 0x1A1F26);
                c.fill_triangle((s * 0.30, s * 0.34), (s * 0.36, s * 0.22), (s * 0.44, s * 0.32), 0xFFFFFF);
                c.fill_triangle((s * 0.70, s * 0.34), (s * 0.64, s * 0.22), (s * 0.56, s * 0.32), 0xFFFFFF);
            }
            ServiceBrand::Cloudflare => {
                draw_rounded_badge(&mut c, s, 0xFF942E, 0xE56B14);
                c.fill_circle(s * 0.46, s * 0.52, s * 0.17, 0xFFFFFF);
                c.fill_circle(s * 0.64, s * 0.56, s * 0.12, 0xFFFFFF);
                c.fill_circle(s * 0.32, s * 0.58, s * 0.11, 0xFFFFFF);
                c.stroke_line(s * 0.28, s * 0.64, s * 0.70, s * 0.64, s * 0.12, 0xFFFFFF);
            }
            ServiceBrand::Fastmail => {
                draw_rounded_badge(&mut c, s, 0x458AF7, 0x2362D1);
                c.stroke_line(s * 0.24, s * 0.52, s * 0.76, s * 0.52, s * 0.34, 0xFFFFFF);
                c.stroke_line(s * 0.24, s * 0.37, cx, s * 0.55, s * 0.08, 0x2362D1);
                c.stroke_line(s * 0.76, s * 0.37, cx, s * 0.55, s * 0.08, 0x2362D1);
            }
            ServiceBrand::Apple => {
                draw_rounded_badge(&mut c, s, 0x353B45, 0x181B20);
                c.fill_circle(cx, s * 0.56, s * 0.22, 0xFFFFFF);
                c.fill_circle(s * 0.72, s * 0.52, s * 0.10, 0x181B20);
                c.fill_triangle((cx, s * 0.30), (s * 0.58, s * 0.20), (s * 0.54, s * 0.34), 0xFFFFFF);
            }
            ServiceBrand::Aws => {
                draw_rounded_badge(&mut c, s, 0x364152, 0x1E2530);
                c.fill_circle(cx, s * 0.44, s * 0.17, 0xFF9900);
                draw_arc(&mut c, (cx, s * 0.52), s * 0.26, (PI * 0.18, PI * 0.82), s * 0.09, 0xFF9900);
            }
            ServiceBrand::SshTerminal => {
                draw_rounded_badge(&mut c, s, 0x3A414D, 0x1D222A);
                c.stroke_circle_directional(s * 0.36, cy, s * 0.09, s * 0.17, 0xFFFFFF, 0xFFFFFF);
                c.stroke_line(s * 0.49, cy, s * 0.76, cy, s * 0.09, 0xFFFFFF);
                c.stroke_line(s * 0.68, cy, s * 0.68, s * 0.64, s * 0.08, 0xFFFFFF);
            }
            ServiceBrand::ApiBolt => {
                draw_rounded_badge(&mut c, s, 0xF5B727, 0xD97706);
                c.fill_triangle((s * 0.56, s * 0.20), (s * 0.32, s * 0.54), (s * 0.54, s * 0.54), 0xFFFFFF);
                c.fill_triangle((s * 0.46, s * 0.46), (s * 0.68, s * 0.46), (s * 0.44, s * 0.80), 0xFFFFFF);
            }
            ServiceBrand::Generic { bg_rgb } => {
                draw_rounded_badge(&mut c, s, bg_rgb, darken_rgb(bg_rgb, 0.78));
                c.stroke_circle_directional(s * 0.38, s * 0.44, s * 0.09, s * 0.17, 0xFFFFFF, 0xFFFFFF);
                c.stroke_line(s * 0.48, s * 0.53, s * 0.70, s * 0.74, s * 0.09, 0xFFFFFF);
            }
        },
        PwIcon::TotpRing {
            remaining_bucket,
            color_rgb,
            track_rgb,
        } => {
            let sw = (s * 0.11).max(2.0);
            let r = s * 0.41;
            // Background track ring
            c.stroke_circle_directional(cx, cy, (r - sw * 0.5).max(1.0), r + sw * 0.5, track_rgb, track_rgb);
            // Active progress arc clockwise from 12 o'clock (-PI/2)
            let frac = (f32::from(remaining_bucket) / 30.0).clamp(0.03, 1.0);
            let sweep = frac * 2.0 * PI;
            draw_arc(&mut c, (cx, cy), r, (-PI * 0.5, -PI * 0.5 + sweep), sw, color_rgb);
        }
    }

    c
}

fn draw_rounded_badge(c: &mut AaCanvas, s: f32, top_rgb: u32, bottom_rgb: u32) {
    let r = s * 0.44;
    c.fill_circle_vertical_gradient(s * 0.5, s * 0.5, r, &[(top_rgb, 0.0), (bottom_rgb, 1.0)]);
}

fn darken_rgb(rgb: u32, factor: f32) -> u32 {
    let r = (((rgb >> 16) & 0xff) as f32 * factor).clamp(0.0, 255.0) as u32;
    let g = (((rgb >> 8) & 0xff) as f32 * factor).clamp(0.0, 255.0) as u32;
    let b = ((rgb & 0xff) as f32 * factor).clamp(0.0, 255.0) as u32;
    (r << 16) | (g << 8) | b
}

fn draw_arc(
    c: &mut AaCanvas,
    center: (f32, f32),
    radius: f32,
    angles: (f32, f32),
    stroke: f32,
    rgb: u32,
) {
    let (cx, cy) = center;
    let (a0, a1) = angles;
    let steps = 28usize;
    for i in 0..steps {
        let t0 = i as f32 / steps as f32;
        let t1 = (i + 1) as f32 / steps as f32;
        let p0 = a0 + (a1 - a0) * t0;
        let p1 = a0 + (a1 - a0) * t1;
        c.stroke_line(
            cx + radius * p0.cos(),
            cy + radius * p0.sin(),
            cx + radius * p1.cos(),
            cy + radius * p1.sin(),
            stroke,
            rgb,
        );
    }
}
