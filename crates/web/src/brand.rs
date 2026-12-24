//! The look that a provider chose for its customers: colours, logo and icon.
//! Colours are adjusted so that text on and in them can always be read.

use base64::{Engine, engine::general_purpose::STANDARD};
use panelkeel_proto::accounts::Brand;
use std::hash::{DefaultHasher, Hash, Hasher};

type Rgb = [f64; 3];
const WHITE: Rgb = [255.0; 3];
const BLACK: Rgb = [0.0; 3];
/// The darkest place for links on light screens, and the lightest one on dark screens. See `panel.css`.
const LIGHT: Rgb = [234.0, 240.0, 241.0];
const DARK: Rgb = [36.0, 50.0, 55.0];
/// What WCAG asks for text, with some room for places that are tinted.
const READABLE: f64 = 5.0;

fn color(text: &str) -> Option<Rgb> {
    let digits = text.strip_prefix('#').filter(|d| d.len() == 6)?;
    let n = u32::from_str_radix(digits, 16).ok()?;
    Some([n >> 16, n >> 8 & 255, n & 255].map(f64::from))
}

fn hex(c: Rgb) -> String {
    let [r, g, b] = c.map(|v| v.round() as u8);
    format!("#{r:02x}{g:02x}{b:02x}")
}

fn mix(a: Rgb, b: Rgb, part: f64) -> Rgb {
    [0, 1, 2].map(|i| a[i] * (1.0 - part) + b[i] * part)
}

/// The relative luminance of WCAG 2.
fn light(c: Rgb) -> f64 {
    let [r, g, b] = c.map(|v| {
        let v = v / 255.0;
        if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    });
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (a, b) = (light(a), light(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// Black or white, whichever is easier to read on it.
fn ink(on: Rgb) -> Rgb {
    if contrast(on, WHITE) >= contrast(on, BLACK) { WHITE } else { BLACK }
}

/// The colour itself, or the nearest one to it that can be read there.
fn readable(c: Rgb, on: Rgb) -> Rgb {
    let steps = (0..=20).map(|n| mix(c, ink(on), f64::from(n) / 20.0));
    steps.into_iter().find(|c| contrast(*c, on) >= READABLE).unwrap_or(ink(on))
}

fn is_dark(c: Rgb) -> bool {
    ink(c) == WHITE
}

pub fn style(brand: &Brand) -> String {
    let colors = &brand.brand.colors;
    let mut css = String::new();
    // More exact than the names in `panel.css`, which it follows.
    let root = ":root[data-service=\"customer\"]";
    if let Some(hull) = color(&colors.primary) {
        let ink = ink(hull);
        let away = if ink == WHITE { BLACK } else { WHITE };
        let quiet = if contrast(hull, ink) >= 7.0 { mix(ink, hull, 0.2) } else { ink };
        css += &format!(
            "{root}{{--hull:{};--hull-high:{};--hull-ink:{};--hull-quiet:{}}}\n",
            hex(hull),
            hex(mix(hull, away, 0.2)),
            hex(ink),
            hex(quiet)
        );
    }
    if let Some(mark) = color(&colors.accent) {
        css += &format!("{root}{{--mark:{}}}\n", hex(mark));
    }
    if let Some(link) = color(&colors.link) {
        let names = |on: Rgb| {
            let c = readable(link, on);
            format!("--accent:{};--accent-soft:{};--on-accent:{}", hex(c), hex(mix(on, c, 0.05)), hex(ink(c)))
        };
        css += &format!("{root}{{{}}}\n", names(LIGHT));
        css += &format!("@media (prefers-color-scheme:dark){{{root}{{{}}}}}\n", names(DARK));
    }
    css
}

/// The name of the logo that fits the menu, or the other one if there is only that.
pub fn logo(brand: &Brand) -> Option<&'static str> {
    let logo = &brand.brand.logo;
    let dark = color(&brand.brand.colors.primary).is_none_or(is_dark);
    let all = [("forDarkBackground", &logo.for_dark_background), ("forLightBackground", &logo.for_light_background)];
    let fits = |i: usize| (!all[i].1.is_empty()).then_some(all[i].0);
    if dark { fits(0).or(fits(1)) } else { fits(1).or(fits(0)) }
}

/// A picture with its type. The broker has checked that it is one of these.
pub fn picture(brand: &Brand, name: &str) -> Option<(&'static str, Vec<u8>)> {
    let text = match name {
        "forDarkBackground" => &brand.brand.logo.for_dark_background,
        "forLightBackground" => &brand.brand.logo.for_light_background,
        "favicon" => &brand.brand.favicon,
        _ => return None,
    };
    let bytes = STANDARD.decode(text).ok().filter(|b| !b.is_empty())?;
    let kind = if bytes.starts_with(b"\x89PNG") {
        "image/png"
    } else if bytes.starts_with(&[0, 0, 1, 0]) {
        "image/x-icon"
    } else {
        "image/svg+xml"
    };
    Some((kind, bytes))
}

/// Changes with the look, so that browsers may keep its files.
pub fn version(brand: &Brand) -> String {
    let mut hasher = DefaultHasher::new();
    format!("{brand:?}").hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brand(primary: &str, link: &str) -> Brand {
        let mut b = Brand::default();
        b.brand.colors.primary = primary.into();
        b.brand.colors.link = link.into();
        b
    }

    #[test]
    fn every_colour_can_be_read() {
        for n in (0..0x100_0000).step_by(0x04_1b35) {
            let c = color(&format!("#{n:06x}")).unwrap();
            assert!(contrast(c, ink(c)) >= 4.5, "{n:06x}");
            for on in [LIGHT, DARK] {
                let link = readable(c, on);
                assert!(contrast(link, on) >= 4.5 && contrast(link, mix(on, link, 0.05)) >= 4.5, "{n:06x}");
                assert!(contrast(link, ink(link)) >= 4.5, "{n:06x}");
            }
        }
        // One that is fine already stays.
        assert_eq!(hex(readable(color("#0a4060").unwrap(), LIGHT)), "#0a4060");
    }

    #[test]
    fn only_colours_get_into_the_style() {
        assert!(style(&brand("#1a5276", "")).starts_with(":root[data-service=\"customer\"]{--hull:#1a5276;"));
        assert_eq!(style(&Brand::default()), "");
        assert_eq!(style(&brand("red}body{x:y", "#12345")), "");
    }

    #[test]
    fn the_logo_fits_the_menu() {
        let mut b = brand("", "");
        assert_eq!(logo(&b), None);
        b.brand.logo.for_light_background = "PHN2Zz4=".into();
        assert_eq!(logo(&b), Some("forLightBackground"), "better than none");
        b.brand.logo.for_dark_background = "PHN2Zz4=".into();
        assert_eq!(logo(&b), Some("forDarkBackground"));
        b.brand.colors.primary = "#f0f0f0".into();
        assert_eq!(logo(&b), Some("forLightBackground"));
        assert_eq!(picture(&b, "forLightBackground").unwrap(), ("image/svg+xml", b"<svg>".to_vec()));
        assert!(picture(&b, "favicon").is_none() && picture(&b, "../x").is_none());
    }
}
