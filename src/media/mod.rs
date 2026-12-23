//! Per-attachment scanning with source-relative Unicode offsets.
mod office;
mod pdf;
use base64::{Engine, engine::general_purpose::STANDARD};
use image::{DynamicImage, ImageFormat, ImageReader, imageops::FilterType};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Cursor,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_TEXT: usize = 2 * 1024 * 1024;
const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const PPTX: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";
const ODT: &str = "application/vnd.oasis.opendocument.text";

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct Attachment {
    pub filename: String,
    pub content_base64: String,
    pub mime_type: Option<String>,
}
impl Attachment {
    pub fn inline(part: &serde_json::Value, i: usize) -> Self {
        let mut data = part["image_url"]["url"]
            .as_str()
            .or_else(|| part["image_url"].as_str())
            .unwrap_or_default()
            .to_string();
        for key in ["source", "inline_data", "inlineData"] {
            let obj = &part[key];
            if let Some(b64) = obj["data"].as_str() {
                let mime = ["media_type", "mime_type", "mimeType"]
                    .iter()
                    .find_map(|k| obj[*k].as_str())
                    .unwrap_or("image/png");
                data = if b64.starts_with("data:") {
                    b64.into()
                } else {
                    format!("data:{mime};base64,{b64}")
                };
            }
        }
        if !data.starts_with("data:") {
            data.clear();
        }
        Self {
            filename: format!("inline_{i}"),
            content_base64: data,
            mime_type: None,
        }
    }
    pub fn mime(&self) -> &str {
        let ext = self
            .filename
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "pdf" => "application/pdf",
            "docx" => DOCX,
            "xlsx" => XLSX,
            "pptx" => PPTX,
            "odt" => ODT,
            "jpg" | "jpeg" => "image/jpeg",
            "png" => "image/png",
            "bmp" => "image/bmp",
            "gif" => "image/gif",
            "tiff" | "tif" => "image/tiff",
            "webp" => "image/webp",
            "json" => "application/json",
            "xml" => "application/xml",
            "csv" => "text/csv",
            "yaml" | "yml" => "text/yaml",
            "txt" | "log" | "env" | "md" | "py" | "js" | "ts" | "java" | "go" | "rs" | "rb"
            | "sh" | "sql" | "html" | "css" | "ini" | "conf" | "cfg" => "text/plain",
            _ => self
                .content_base64
                .strip_prefix("data:")
                .and_then(|s| s.split_once(';'))
                .map(|x| x.0)
                .or(self.mime_type.as_deref())
                .unwrap_or("application/octet-stream"),
        }
    }
    pub fn extract(&self, limit: usize) -> Result<Extraction> {
        let mime = self.mime();
        let encoded = if self.content_base64.starts_with("data:") {
            self.content_base64
                .split_once(";base64,")
                .ok_or("bad URI")?
                .1
        } else {
            &self.content_base64
        };
        if encoded.len() > limit.div_ceil(3) * 4 {
            return Err("too large".into());
        }
        let bytes = STANDARD.decode(encoded)?;
        if bytes.is_empty() || bytes.len() > limit {
            return Err("invalid size".into());
        }
        let (text, method, image) = match mime {
            "application/pdf" => (pdf::extract(&bytes)?, "pdftotext + OCR fallback", None),
            DOCX | XLSX | PPTX | ODT => (office::extract(&bytes, mime)?, "office-xml", None),
            "image/png" | "image/jpg" | "image/jpeg" | "image/gif" | "image/tiff" | "image/bmp"
            | "image/webp" => {
                let mut reader = ImageReader::new(Cursor::new(&bytes)).with_guessed_format()?;
                let mut limits = image::Limits::default();
                limits.max_image_width = Some(10000);
                limits.max_image_height = Some(10000);
                limits.max_alloc = Some(96 << 20);
                reader.limits(limits);
                let img = reader.decode()?;
                let temp = tempfile::tempdir()?;
                let input = temp.path().join("scan.png");
                let scale = if img.width() <= 1500 && img.height() <= 1000 {
                    3
                } else {
                    1
                };
                let scaled = img.resize_exact(
                    img.width() * scale,
                    img.height() * scale,
                    FilterType::Lanczos3,
                );
                scaled.save(&input)?;
                let tsv = run(
                    temp.path(),
                    "tesseract",
                    &["scan.png", "stdout", "--psm", "6", "tsv"],
                )?;
                let mut text = String::new();
                let mut lines: Vec<(usize, u32, u32)> = vec![];
                for line in tsv.lines().skip(1) {
                    let cols: Vec<_> = line.splitn(12, '\t').collect();
                    if cols.len() != 12 {
                        continue;
                    }
                    if cols[0] == "4" {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        let top = cols[7].parse::<u32>()? / scale;
                        let height = cols[9].parse::<u32>()? / scale;
                        lines.push((
                            text.chars().count(),
                            top.saturating_sub(4),
                            top + height + 5,
                        ));
                    }
                    if cols[0] == "5" && !cols[11].is_empty() {
                        if !text.is_empty() && !text.ends_with('\n') {
                            text.push(' ');
                        }
                        text.push_str(cols[11]);
                    }
                }
                (text, "tesseract", Some(Ocr { img, lines }))
            }
            m if m.starts_with("text/")
                || matches!(
                    m,
                    "application/json"
                        | "application/xml"
                        | "application/yaml"
                        | "application/x-yaml"
                        | "application/javascript"
                ) =>
            {
                let s = if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
                    if bytes.len() % 2 != 0 {
                        return Err("truncated UTF-16".into());
                    }
                    let decode = if bytes[0] == 0xff {
                        u16::from_le_bytes
                    } else {
                        u16::from_be_bytes
                    };
                    String::from_utf16(
                        &bytes[2..]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .copied()
                            .map(decode)
                            .collect::<Vec<_>>(),
                    )?
                } else {
                    std::str::from_utf8(&bytes)?
                        .trim_start_matches('\u{feff}')
                        .to_string()
                };
                if s.contains('\0') {
                    return Err("binary input".into());
                }
                (s, "utf-8", None)
            }
            _ => return Err("unknown media".into()),
        };
        if text.trim().is_empty() || text.len() > MAX_TEXT {
            return Err("no usable text".into());
        }
        Ok(Extraction {
            text,
            method,
            image,
            document: matches!(mime, DOCX | XLSX | PPTX | ODT | "application/pdf").then_some(bytes),
        })
    }
}
struct Ocr {
    img: DynamicImage,
    lines: Vec<(usize, u32, u32)>,
}
pub struct Extraction {
    pub text: String,
    pub method: &'static str,
    image: Option<Ocr>,
    document: Option<Vec<u8>>,
}
impl Extraction {
    pub fn sanitize(
        &self,
        file: &Attachment,
        safe: &str,
        hits: &[crate::detect::Hit],
    ) -> Result<Attachment> {
        let (mime, bytes) = match file.mime() {
            "application/pdf" => (
                "application/pdf",
                pdf::render(
                    self.document.as_deref().ok_or("missing PDF")?,
                    &self.text,
                    hits,
                )?,
            ),
            DOCX | XLSX | PPTX | ODT => (
                file.mime(),
                office::render(
                    self.document.as_deref().ok_or("missing archive")?,
                    file.mime(),
                    hits,
                )?,
            ),
            _ if self.image.is_some() => {
                let ocr = self.image.as_ref().unwrap();
                let mut img = ocr.img.to_rgb8();
                if ocr.lines.is_empty() {
                    return Err("missing OCR positions".into());
                }
                for (i, &(start, y, end_y)) in ocr.lines.iter().enumerate() {
                    let end = ocr.lines.get(i + 1).map_or(usize::MAX, |line| line.0);
                    if hits.iter().any(|h| h.start < end && h.end > start) {
                        for row in y..end_y.min(img.height()) {
                            for x in 0..img.width() {
                                img.put_pixel(x, row, image::Rgb([0, 0, 0]));
                            }
                        }
                    }
                }
                let mut bytes = Cursor::new(Vec::new());
                img.write_to(&mut bytes, ImageFormat::Png)?;
                ("image/png", bytes.into_inner())
            }
            _ => (file.mime(), safe.as_bytes().to_vec()),
        };
        Ok(Attachment {
            filename: file.filename.clone(),
            mime_type: Some(mime.into()),
            content_base64: format!("data:{mime};base64,{}", STANDARD.encode(bytes)),
        })
    }
}
fn run(dir: &Path, tool: &str, args: &[&str]) -> Result<String> {
    let output = dir.join("extraction.txt");
    let mut child = Command::new(tool)
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(fs::File::create(&output)?)
        .stderr(Stdio::null())
        .spawn()?;
    let Some(status) = child.wait_timeout(Duration::from_secs(15))? else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("extraction timed out".into());
    };
    if !status.success() || output.metadata()?.len() > 16 << 20 {
        return Err("extraction failed".into());
    }
    Ok(fs::read_to_string(output)?)
}
