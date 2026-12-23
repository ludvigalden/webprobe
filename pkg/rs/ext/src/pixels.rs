//! Host-side pixel reads over a captured shot, and the PNG validity
//! gate every written shot passes: decode, non-zero dimensions. The
//! narrow set — sample, contrast, dominant, luminance — is what ships.

use std::collections::BTreeMap;
use std::path::Path;

/// A decoded image: its dimensions, its bytes per pixel (a png keeps
/// its own colour type — screenshots arrive rgb or rgba), row-major.
pub struct Image {
    pub width: u64,
    pub height: u64,
    pub channels: usize,
    pub bytes: Vec<u8>,
    /// How many of its pixels make a CSS pixel, which is what a document
    /// counts in.
    pub scale: f64,
}

impl Image {
    /// The same image at `scale` pixels to a CSS pixel.
    pub fn at_scale(mut self, scale: f64) -> Self {
        if scale.is_finite() && scale > 0.0 {
            self.scale = scale;
        }
        self
    }

    /// `at=` names a place this image does not have; its size in the
    /// pixels `at=` counts in.
    fn outside(&self, at: &str) -> PixelsError {
        let css = |side: u64| (side as f64 / self.scale).round() as u64;
        PixelsError::OutOfRange(at.to_owned(), css(self.width), css(self.height))
    }

    /// Set `columns` white ones before the first: what lies left of a page.
    pub fn pad_left(&mut self, columns: u64) {
        let lead = vec![255; columns as usize * self.channels];
        let rows = self.bytes.chunks(self.stride());
        self.bytes = rows.flat_map(|row| [&lead, row].concat()).collect();
        self.width += columns;
    }

    fn stride(&self) -> usize {
        self.width as usize * self.channels
    }

    fn pixel(&self, x: u64, y: u64) -> Option<&[u8]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let at = y as usize * self.stride() + x as usize * self.channels;
        self.bytes.get(at..at + self.channels)
    }

    fn pixel_mut(&mut self, x: u64, y: u64) -> Option<&mut [u8]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let at = y as usize * self.stride() + x as usize * self.channels;
        let end = at + self.channels;
        self.bytes.get_mut(at..end)
    }
}

/// Why a pixel read or the validity gate failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PixelsError {
    #[error("the image {0:?} was not read: {1}")]
    Unreadable(String, String),
    #[error("the image {0:?} is not a decodable png")]
    Invalid(String),
    #[error("the colour {0:?} is not a #rgb, #rrggbb or rgb(r,g,b) spelling")]
    Color(String),
    #[error("the point {0:?} lies outside the {1}x{2} image")]
    OutOfRange(String, u64, u64),
}

/// The PNG validity gate: the bytes decode and name non-zero
/// dimensions. Its answer is the shot's size.
pub fn validate_png(bytes: &[u8]) -> Result<(u64, u64), PixelsError> {
    let (width, height) = decode_bytes(bytes, "the shot")?;
    if width == 0 || height == 0 {
        return Err(PixelsError::Invalid("the shot".to_owned()));
    }
    Ok((width, height))
}

/// Decode a shot from the run tree.
pub fn decode(path: &Path) -> Result<Image, PixelsError> {
    let name = path.display().to_string();
    let bytes = std::fs::read(path)
        .map_err(|error| PixelsError::Unreadable(name.clone(), error.to_string()))?;
    decode_png(&bytes).map_err(|_| PixelsError::Invalid(name.clone()))
}

/// Decode a shot from bytes: a screenshot's masking surface.
pub fn decode_png(bytes: &[u8]) -> Result<Image, PixelsError> {
    let mut decoder = png::Decoder::new(bytes);
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder
        .read_info()
        .map_err(|_| PixelsError::Invalid("the shot".to_owned()))?;
    let mut buffer = vec![0; reader.output_buffer_size()];
    reader
        .next_frame(&mut buffer)
        .map_err(|_| PixelsError::Invalid("the shot".to_owned()))?;
    let channels = match reader.info().color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::Rgb => 3,
        png::ColorType::GrayscaleAlpha => 2,
        _ => 4,
    };
    Ok(Image {
        width: reader.info().width.into(),
        height: reader.info().height.into(),
        channels,
        bytes: buffer,
        scale: 1.0,
    })
}

fn decode_bytes(bytes: &[u8], name: &str) -> Result<(u64, u64), PixelsError> {
    let decoder = png::Decoder::new(bytes);
    let reader = decoder
        .read_info()
        .map_err(|_| PixelsError::Invalid(name.to_owned()))?;
    Ok((reader.info().width.into(), reader.info().height.into()))
}

/// One colour as reported to documents: `rgb(r, g, b)`.
pub fn spelled(red: u8, green: u8, blue: u8) -> String {
    format!("rgb({red}, {green}, {blue})")
}

/// The colour at one `x,y` point of a shot, in CSS pixels.
pub fn sample(image: &Image, at: &str) -> Result<String, PixelsError> {
    let (x, y) = point(at, image.scale).ok_or_else(|| image.outside(at))?;
    let bytes = image.pixel(x, y).ok_or_else(|| image.outside(at))?;
    Ok(spelled(bytes[0], bytes[1], bytes[2]))
}

/// The WCAG 2.x contrast ratio of two colours, to two decimals.
pub fn contrast(fg: &str, bg: &str) -> Result<String, PixelsError> {
    let fg = colour(fg)?;
    let bg = colour(bg)?;
    let first = luminance(fg);
    let second = luminance(bg);
    let (lighter, darker) = if first >= second {
        (first, second)
    } else {
        (second, first)
    };
    let ratio = (lighter + 0.05) / (darker + 0.05);
    Ok(format!("{ratio:.2}"))
}

/// The WCAG relative luminance, 0 (black) to 1 (white), to four
/// decimals, of one colour a document names.
pub fn colour_luminance(spelled: &str) -> Result<String, PixelsError> {
    Ok(format!("{:.4}", luminance(colour(spelled)?)))
}

/// The WCAG relative luminance of a shot's background: of one `x,y`
/// point, of the `x,y,width,height` region's mean (each pixel's own
/// luminance, averaged), or of the whole shot's mean when no `at` is
/// named. The mean is what text over a canvas sits on, where no one
/// computed style names it.
pub fn region_luminance(image: &Image, at: Option<&str>) -> Result<String, PixelsError> {
    let (x, y, width, height) = match at {
        None => (0, 0, image.width, image.height),
        Some(at) => region(at, image.scale).ok_or_else(|| image.outside(at))?,
    };
    let out = |at: &str| image.outside(at);
    if width == 0
        || height == 0
        || x.saturating_add(width) > image.width
        || y.saturating_add(height) > image.height
    {
        return Err(out(at.unwrap_or("0,0")));
    }
    let mut sum = 0.0;
    for row in y..y + height {
        for column in x..x + width {
            let pixel = image
                .pixel(column, row)
                .ok_or_else(|| out(at.unwrap_or("0,0")))?;
            // A grey shot carries one channel (two with alpha).
            let (r, g, b) = if image.channels >= 3 {
                (pixel[0], pixel[1], pixel[2])
            } else {
                (pixel[0], pixel[0], pixel[0])
            };
            sum += luminance((r, g, b));
        }
    }
    Ok(format!("{:.4}", sum / (width * height) as f64))
}

/// One `x,y` point, or an `x,y,width,height` region, as `at=` spells it;
/// a point is a region of one pixel.
fn region(at: &str, scale: f64) -> Option<(u64, u64, u64, u64)> {
    let numbers: Vec<f64> = at
        .split(',')
        .map(|number| number.trim().parse().ok())
        .collect::<Option<_>>()?;
    let sound = |number: &f64| *number >= 0.0 && *number < f64::from(u32::MAX);
    if !numbers.iter().all(sound) {
        return None;
    }
    match numbers.as_slice() {
        [x, y] => Some(((x * scale) as u64, (y * scale) as u64, 1, 1)),
        [x, y, width, height] => {
            // An edge between two pixels is drawn at the nearer.
            let across = |start: f64, length: f64| {
                let first = (start * scale).round() as u64;
                (first, ((start + length) * scale).round() as u64 - first)
            };
            let ((x, width), (y, height)) = (across(*x, *width), across(*y, *height));
            Some((x, y, width, height))
        }
        _ => None,
    }
}

/// The most common colour of a shot, exact pixel counting.
pub fn dominant(image: &Image) -> String {
    let mut counts: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for row in 0..image.height {
        for column in 0..image.width {
            if let Some(pixel) = image.pixel(column, row) {
                *counts.entry(pixel.to_vec()).or_default() += 1;
            }
        }
    }
    let (colour, _) = counts
        .iter()
        .max_by_key(|(colour, count)| (*count, (*colour).clone()))
        .expect("a decoded image has at least one pixel");
    spelled(colour[0], colour[1], colour[2])
}

/// Paint opaque black over one rectangle of a shot, the masking a
/// `mask` child performs: x, y, width and height in CSS pixels. A pixel it
/// covers in part is covered whole.
pub fn mask(image: &mut Image, x: f64, y: f64, width: f64, height: f64) {
    let along = |start: f64, length: f64| {
        let (first, last) = (start * image.scale, (start + length) * image.scale);
        // A float is a hair off a whole number it stands for.
        ((first + 0.01).floor().max(0.0) as u64)..((last - 0.01).ceil().max(0.0) as u64)
    };
    if width <= 0.0 || height <= 0.0 {
        return;
    }
    let (rows, columns) = (along(y, height), along(x, width));
    for row in rows.start..rows.end.min(image.height) {
        for column in columns.start..columns.end.min(image.width) {
            if let Some(pixel) = image.pixel_mut(column, row) {
                pixel[..3].fill(0);
                if pixel.len() == 4 {
                    pixel[3] = 255;
                }
            }
        }
    }
}

/// Encode a shot back to PNG bytes, after masking.
pub fn encode(image: &Image) -> Result<Vec<u8>, PixelsError> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, image.width as u32, image.height as u32);
    encoder.set_color(match image.channels {
        1 => png::ColorType::Grayscale,
        2 => png::ColorType::GrayscaleAlpha,
        3 => png::ColorType::Rgb,
        _ => png::ColorType::Rgba,
    });
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|_| PixelsError::Invalid("the masked shot".to_owned()))?;
    writer
        .write_image_data(&image.bytes)
        .map_err(|_| PixelsError::Invalid("the masked shot".to_owned()))?;
    drop(writer);
    Ok(bytes)
}

/// One `x,y` point as a pixels `at=` spells it.
/// The pixel an `x,y` point lies in: a `box` gives fractions of one.
fn point(at: &str, scale: f64) -> Option<(u64, u64)> {
    let (x, y) = at.split_once(',')?;
    let within = |side: &str| {
        let side: f64 = side.trim().parse().ok()?;
        (side >= 0.0 && side < f64::from(u32::MAX)).then_some((side * scale) as u64)
    };
    Some((within(x)?, within(y)?))
}

/// One colour the document names: #rgb, #rrggbb or rgb(r,g,b).
fn colour(spelled: &str) -> Result<(u8, u8, u8), PixelsError> {
    let text = spelled.trim();
    let digit = |half: &str| u8::from_str_radix(half, 16).ok();
    if let Some(digits) = text.strip_prefix('#') {
        return match digits.as_bytes() {
            [r, g, b]
                if r.is_ascii_hexdigit() && g.is_ascii_hexdigit() && b.is_ascii_hexdigit() =>
            {
                let wide = |half: u8| (half as char).to_digit(16).map(|v| (v * 16 + v) as u8);
                match (wide(*r), wide(*g), wide(*b)) {
                    (Some(r), Some(g), Some(b)) => Ok((r, g, b)),
                    _ => Err(PixelsError::Color(spelled.to_owned())),
                }
            }
            _ => match (
                digits.get(0..2).and_then(digit),
                digits.get(2..4).and_then(digit),
                digits.get(4..6).and_then(digit),
            ) {
                (Some(r), Some(g), Some(b)) if digits.len() == 6 => Ok((r, g, b)),
                _ => Err(PixelsError::Color(spelled.to_owned())),
            },
        };
    }
    if let Some(rest) = text
        .strip_prefix("rgb(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        let channels: Vec<&str> = rest.split(',').map(str::trim).collect();
        if channels.len() == 3 {
            let parsed = channels
                .iter()
                .map(|c| c.parse::<u8>().ok())
                .collect::<Vec<_>>();
            if let [Some(r), Some(g), Some(b)] = parsed.as_slice() {
                return Ok((*r, *g, *b));
            }
        }
    }
    Err(PixelsError::Color(spelled.to_owned()))
}

/// WCAG relative luminance of one colour.
fn luminance((red, green, blue): (u8, u8, u8)) -> f64 {
    let channel = |whole: u8| {
        let share = f64::from(whole) / 255.0;
        if share <= 0.04045 {
            share / 12.92
        } else {
            ((share + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)
}
