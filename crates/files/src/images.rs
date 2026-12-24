//! Pictures: their size, other formats, other sizes, thumbnails.
//!
//! This runs as the customer and without the rest of the server in sight, because pictures come
//! from strangers and reading them is work with many mistakes in its history.

use crate::*;
use image::{
    AnimationDecoder, DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, ImageFormat, ImageReader, Limits,
    codecs::{gif::GifDecoder, jpeg::JpegEncoder, png::PngDecoder, webp::WebPDecoder},
    imageops::FilterType,
};
use panelkeel_proto::files::tools::Thumbnail;
use std::io::{BufReader, Cursor};

const MOST_SIDE: u32 = 20_000;
/// A small file can hold a picture that needs all memory.
const MOST_MEMORY: u64 = 400 << 20;
const MOST_NEW_PIXELS: u64 = 50_000_000;
const THUMBNAILS: &str = "thumbnails";
/// Others wait for the next call, since one call has little time.
const MOST_THUMBNAILS: usize = 500;
const THUMBNAIL_TIME: Duration = Duration::from_secs(60);

fn limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MOST_SIDE);
    limits.max_image_height = Some(MOST_SIDE);
    limits.max_alloc = Some(MOST_MEMORY);
    limits
}

fn format(name: &str) -> Result<ImageFormat> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "png" => ImageFormat::Png,
        "jpg" | "jpeg" => ImageFormat::Jpeg,
        "gif" => ImageFormat::Gif,
        "webp" => ImageFormat::WebP,
        "bmp" => ImageFormat::Bmp,
        "tif" | "tiff" => ImageFormat::Tiff,
        _ => return Err("The formats are png, jpg, gif, webp, bmp and tiff.".into()),
    })
}

/// Whether the file moves. Only its first picture would be left.
fn moves(bytes: &[u8], format: ImageFormat) -> bool {
    match format {
        ImageFormat::Gif => {
            let Ok(mut gif) = GifDecoder::new(Cursor::new(bytes)) else { return false };
            gif.set_limits(limits()).is_ok() && gif.into_frames().take(2).count() > 1
        }
        ImageFormat::Png => PngDecoder::new(Cursor::new(bytes)).is_ok_and(|d| d.is_apng().unwrap_or(false)),
        ImageFormat::WebP => WebPDecoder::new(Cursor::new(bytes)).is_ok_and(|d| d.has_animation()),
        _ => false,
    }
}

fn encode(picture: &DynamicImage, format: ImageFormat) -> image::ImageResult<Vec<u8>> {
    let mut out = Vec::new();
    match format {
        ImageFormat::Jpeg => {
            // Without this, what was transparent would be black.
            let picture = on_white(picture);
            JpegEncoder::new_with_quality(&mut out, 90).write_image(
                picture.as_raw(),
                picture.width(),
                picture.height(),
                ExtendedColorType::Rgb8,
            )?;
        }
        ImageFormat::Png | ImageFormat::Tiff => picture.write_to(&mut Cursor::new(&mut out), format)?,
        // These hold nothing finer.
        _ => DynamicImage::from(picture.to_rgba8()).write_to(&mut Cursor::new(&mut out), format)?,
    }
    Ok(out)
}

fn on_white(picture: &DynamicImage) -> image::RgbImage {
    if !picture.color().has_alpha() {
        return picture.to_rgb8();
    }
    let from = picture.to_rgba8();
    image::RgbImage::from_fn(from.width(), from.height(), |x, y| {
        let [r, g, b, a] = from.get_pixel(x, y).0;
        let mix = |c: u8| ((c as u32 * a as u32 + 255 * (255 - a as u32)) / 255) as u8;
        image::Rgb([mix(r), mix(g), mix(b)])
    })
}

struct Picture {
    image: DynamicImage,
    format: ImageFormat,
    mode: u32,
}

impl Home {
    fn picture_problem(&self, spot: &Spot, e: &image::ImageError) -> String {
        match e {
            image::ImageError::Limits(_) => format!(
                "“{}” is too large: at most {MOST_SIDE} pixels on a side, and {} MB in memory.",
                self.show(spot),
                MOST_MEMORY >> 20
            ),
            e => format!("“{}” cannot be read as a picture: {e}.", self.show(spot)),
        }
    }

    pub(crate) fn image_size(&self, path: &str) -> Result<(u32, u32)> {
        let spot = self.find(path, Last::Follow, Outside::Under)?;
        let (file, _) = open_file(&self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
        let reader = ImageReader::new(BufReader::new(file)).with_guessed_format();
        let reader = reader.map_err(|e| self.problem(&spot, &e))?;
        reader.into_dimensions().map_err(|e| self.picture_problem(&spot, &e))
    }

    fn picture(&self, spot: &Spot) -> Result<Picture> {
        let (m, bytes) = self.head(spot, MOST_MEMORY)?;
        // By what is in it, because names lie.
        let reader = ImageReader::new(Cursor::new(&bytes)).with_guessed_format();
        let mut reader = reader.map_err(|e| self.problem(spot, &e))?;
        let format = reader.format().ok_or_else(|| format!("“{}” is not a picture.", self.show(spot)))?;
        if moves(&bytes, format) {
            return Err(format!("“{}” is an animation, and only its first picture would be left.", self.show(spot)));
        }
        reader.limits(limits());
        let read = || {
            let mut decoder = reader.into_decoder()?;
            let turned = decoder.orientation()?;
            let mut image = DynamicImage::from_decoder(decoder)?;
            // The new file no longer says how a camera was held.
            image.apply_orientation(turned);
            Ok(image)
        };
        let image = read().map_err(|e| self.picture_problem(spot, &e))?;
        Ok(Picture { image, format, mode: m.mode() & 0o777 })
    }

    fn scaled(&self, picture: Picture, width: u32, height: u32) -> Result<Picture> {
        if width == 0 || height == 0 || width > MOST_SIDE || height > MOST_SIDE {
            return Err(format!("The width and the height must be between 1 and {MOST_SIDE} pixels."));
        }
        if width as u64 * height as u64 > MOST_NEW_PIXELS {
            return Err(format!("The new picture would have more than {MOST_NEW_PIXELS} pixels."));
        }
        let image = picture.image.resize_exact(width, height, FilterType::CatmullRom);
        Ok(Picture { image, ..picture })
    }

    fn save_picture(&self, spot: &Spot, picture: &Picture) -> Result<()> {
        let bytes = encode(&picture.image, picture.format)
            .map_err(|e| format!("“{}” could not be made: {e}.", self.show(spot)))?;
        self.put(spot, picture.mode, |f| f.write_all(&bytes).map_err(|e| self.problem(spot, &e)))
    }

    /// The new file lies beside the old one, which stays.
    pub(crate) fn convert(&self, path: &str, kind: &str) -> Result<String> {
        let format = format(kind)?;
        let spot = self.find(path, Last::Follow, Outside::Refuse)?;
        let new = Spot(spot.0.with_extension(kind.to_ascii_lowercase()));
        // Also if it is the same file: undocumented, and nothing is lost this way.
        if fs::symlink_metadata(self.at(&new)).is_ok() {
            return Err(format!("There is already a file “{}”.", self.show(&new)));
        }
        let picture = self.picture(&spot)?;
        self.save_picture(&new, &Picture { format, ..picture })?;
        Ok(self.show(&new))
    }

    /// `keep_as` is documented as a folder and shown as a file, so both work.
    pub(crate) fn resize(&self, path: &str, width: u32, height: u32, keep_as: Option<&str>) -> Result<String> {
        let spot = self.find(path, Last::Follow, Outside::Refuse)?;
        let new = self.scaled(self.picture(&spot)?, width, height)?;
        if let Some(keep) = keep_as.filter(|k| !k.is_empty()) {
            let mut copy = self.find(keep, Last::Follow, Outside::Refuse)?;
            if fs::metadata(self.at(&copy)).is_ok_and(|m| m.is_dir()) {
                copy.0.push(spot.0.file_name().unwrap_or_default());
            }
            if fs::symlink_metadata(self.at(&copy)).is_ok() {
                return Err(format!("There is already a file “{}”.", self.show(&copy)));
            }
            let (mut old, m) = open_file(&self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
            self.put(&copy, m.mode() & 0o777, |f| {
                io::copy(&mut old, f).map(|_| ()).map_err(|e| self.problem(&copy, &e))
            })?;
        }
        self.save_picture(&spot, &new)?;
        Ok(self.show(&spot))
    }

    /// Percent of the original. The documentation says “by which to reduce”, and leaves open whether
    /// 25 takes a quarter away or leaves one. A quarter is left.
    pub(crate) fn thumbnails(&self, dir: &str, width: u32, height: u32) -> Result<Vec<Thumbnail>> {
        if !(1..=100).contains(&width) || !(1..=100).contains(&height) {
            return Err("The percentages must be between 1 and 100.".into());
        }
        let dir = self.folder(dir)?;
        let mut names = Vec::new();
        for entry in fs::read_dir(self.at(&dir)).map_err(|e| self.problem(&dir, &e))?.flatten() {
            let ending = Path::new(&entry.file_name()).extension().map(|e| e.to_string_lossy().into_owned());
            if entry.file_type().is_ok_and(|t| t.is_file()) && ending.is_some_and(|e| format(&e).is_ok()) {
                names.push(entry.file_name());
            }
        }
        names.sort();
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let into = self.find(&dir.0.join(THUMBNAILS).to_string_lossy(), Last::Follow, Outside::Refuse)?;
        make_dirs(&self.at(&into)).map_err(|e| self.problem(&into, &e))?;
        let until = Instant::now() + THUMBNAIL_TIME;
        let mut all = Vec::new();
        for (n, name) in names.iter().enumerate() {
            let spot = Spot(dir.0.join(name));
            let mut small = std::ffi::OsString::from("tn_");
            small.push(name);
            let new = Spot(into.0.join(small));
            let made = if n >= MOST_THUMBNAILS || Instant::now() > until {
                Err("There was no time left for it.".into())
            } else {
                self.picture(&spot).and_then(|picture| {
                    let part = |side: u32, percent: u32| (side as u64 * percent as u64 / 100).max(1) as u32;
                    let (w, h) = (part(picture.image.width(), width), part(picture.image.height(), height));
                    self.save_picture(&new, &self.scaled(picture, w, h)?)
                })
            };
            all.push(Thumbnail { file: name.to_string_lossy().into_owned(), problem: made.err() });
        }
        Ok(all)
    }
}
