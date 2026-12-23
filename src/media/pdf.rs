use super::{MAX_TEXT, Result, run};
use crate::detect::{Hit, replacements};
use serde_json::json;
use std::fs;

pub fn extract(bytes: &[u8]) -> Result<String> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    fs::write(dir.join("input.pdf"), bytes)?;
    let text = run(dir, "pdftotext", &["-enc", "UTF-8", "input.pdf", "-"])?;
    let mut out = String::new();
    let mut ocr_count = 0;
    for (i, page) in text.split_terminator('\x0c').enumerate() {
        if i >= 100 {
            return Err("page limit".into());
        }
        if page.trim().is_empty() {
            ocr_count += 1;
            if ocr_count > 20 {
                return Err("OCR page limit".into());
            }
            let n = (i + 1).to_string();
            run(
                dir,
                "pdftoppm",
                &[
                    "-f",
                    &n,
                    "-l",
                    &n,
                    "-singlefile",
                    "-scale-to",
                    "2200",
                    "-png",
                    "input.pdf",
                    "page",
                ],
            )?;
            let ocr = run(dir, "tesseract", &["page.png", "stdout"])?;
            if ocr.trim().is_empty() {
                // Permit true blank pages. Reject nonblank, unreadable scans.
                if image::open(dir.join("page.png"))?
                    .to_luma8()
                    .iter()
                    .any(|&x| x < 245)
                {
                    return Err("unreadable PDF page".into());
                }
            }
            out.push_str(&ocr);
        } else {
            out.push_str(page);
        }
        out.push('\x0c');
        if out.len() > MAX_TEXT {
            return Err("too much text".into());
        }
    }
    Ok(out)
}

// Pass data as JSON, never as executable source. MuPDF removes underlying
// glyphs and image pixels, then garbage-collects the old content streams.
pub fn render(data: &[u8], text: &str, hits: &[Hit]) -> Result<Vec<u8>> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let mut pages = vec![];
    let mut offset = 0;
    let edits = replacements(hits);
    if edits.len() > 2048 {
        return Err("PDF redaction limit".into());
    }
    for page in text.split_terminator('\x0c') {
        let chars: Vec<_> = page.chars().collect();
        let end = offset + chars.len();
        let mut targets = Vec::new();
        for &(a, b, label) in &edits {
            if a < end && b > offset {
                let snippet = chars[a.saturating_sub(offset)..b.min(end) - offset]
                    .iter()
                    .collect::<String>();
                let target = json!([snippet.trim(), label]);
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
        }
        pages.push(targets);
        offset = end + 1;
    }
    fs::write(dir.join("input.pdf"), data)?;
    fs::write(dir.join("targets.json"), serde_json::to_vec(&pages)?)?;
    fs::write(dir.join("redact.js"), include_str!("redact.js"))?;
    run(dir, "mutool", &["run", "redact.js"])?;
    let path = dir.join("clean.pdf");
    if path.metadata()?.len() > 64 << 20 {
        return Err("sanitized PDF too large".into());
    }
    let clean = run(dir, "pdftotext", &["-enc", "UTF-8", "clean.pdf", "-"])?;
    let residual = aho_corasick::AhoCorasick::new(hits.iter().map(|h| &h.text_snippet))?;
    if clean.matches('\x0c').count() != pages.len() || residual.is_match(&clean) {
        return Err("PDF verification failed".into());
    }
    Ok(fs::read(path)?)
}
