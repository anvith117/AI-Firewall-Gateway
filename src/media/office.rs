//! Edit the original package. Extraction and rewriting use the same XML walk,
//! so a finding can span multiple formatting runs or escaped XML characters.
use super::{DOCX, ODT, PPTX, Result, XLSX};
use crate::detect::{Hit, replacements};
use quick_xml::{
    Reader,
    escape::{escape, unescape},
    events::Event,
};
use std::{
    collections::HashSet,
    io::{Cursor, Read, Write},
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

type Edit = (usize, usize, &'static str);
#[derive(Default)]
struct Walk {
    text: String,
    position: usize,
    edits: Vec<Edit>,
    next: usize,
    emitted: usize,
}
impl Walk {
    fn separator(&mut self, ch: char) {
        self.text.push(ch);
        self.position += 1;
    }
    fn part(&mut self, s: &str) -> Option<String> {
        let start = self.position;
        self.text.push_str(s);
        self.position += s.chars().count();
        if self
            .edits
            .get(self.next)
            .is_none_or(|e| e.0 >= self.position)
        {
            return None;
        }
        let mut cursor = start;
        let mut chars = s.chars();
        let mut clean = String::new();
        while let Some(&(a, b, label)) = self.edits.get(self.next) {
            if a >= self.position {
                break;
            }
            clean.extend(chars.by_ref().take(a.saturating_sub(cursor)));
            if self.emitted == self.next {
                clean.push_str(label);
                self.emitted += 1;
            }
            chars
                .by_ref()
                .take(b.min(self.position) - a.max(start))
                .for_each(drop);
            cursor = b.min(self.position);
            if b > self.position {
                break;
            }
            self.next += 1;
        }
        clean.extend(chars);
        Some(clean)
    }

    fn xml(&mut self, xml: &str, mime: &str) -> Result<String> {
        let mut reader = Reader::from_str(xml);
        let mut inside = 0usize;
        let mut out = String::new();
        let mut cell = None;
        let mut scalar_label = None;
        loop {
            let before = reader.buffer_position() as usize;
            let event = reader.read_event()?;
            let raw = &xml[before..reader.buffer_position() as usize];
            let mut decoded = None;
            match event {
                Event::Start(ref tag) => {
                    match tag.local_name().as_ref() {
                        b"c" if mime == XLSX => {
                            let typ = tag.try_get_attribute("t")?;
                            let ty = typ.as_ref().map(|a| a.value.as_ref());
                            // Shared string references are indices, not user data.
                            let mut start = tag.to_owned();
                            start.clear_attributes();
                            for a in tag.attributes() {
                                let a = a?;
                                if a.key.as_ref() != b"t" {
                                    start.push_attribute(a);
                                }
                            }
                            let name = std::str::from_utf8(tag.name().as_ref())?.to_string();
                            let prefix = name.strip_suffix('c').unwrap_or("");
                            cell = Some((
                                out.len(),
                                ty == Some(b"s"),
                                ty != Some(b"inlineStr"),
                                format!(
                                    "<{} t=\"inlineStr\"><{prefix}is><{prefix}t>",
                                    std::str::from_utf8(&start)?
                                ),
                                format!("</{prefix}t></{prefix}is></{name}>"),
                            ));
                        }
                        b"v" if cell.as_ref().is_some_and(|c| c.1) => {}
                        b"t" | b"v" | b"f" | b"delText" | b"instrText" => inside += 1,
                        b"p" | b"h" if mime == ODT => inside += 1,
                        _ => {}
                    }
                }
                Event::Text(s) if inside > 0 => decoded = Some(s.decode()?.into_owned()),
                Event::CData(s) if inside > 0 => decoded = Some(s.decode()?.into_owned()),
                Event::GeneralRef(s) if inside > 0 => {
                    decoded = Some(unescape(&format!("&{};", s.decode()?))?.into_owned())
                }
                Event::End(tag) => {
                    let key = tag.local_name();
                    let k = key.as_ref();
                    if matches!(k, b"t" | b"v" | b"f" | b"delText" | b"instrText")
                        || (mime == ODT && matches!(k, b"p" | b"h"))
                    {
                        inside = inside.saturating_sub(1);
                    }
                    if matches!(k, b"p" | b"h" | b"row" | b"si") {
                        self.separator('\n');
                    }
                    if matches!(k, b"c" | b"f") {
                        self.separator('\t');
                    }
                    if k == b"c"
                        && let Some((offset, _, _, open, close)) = cell.take()
                        && let Some(label) = scalar_label.take()
                    {
                        // A masked number or formula cannot remain a numeric cell.
                        // Remove any cached value and retain the address and style.
                        out.truncate(offset);
                        out.push_str(&open);
                        out.push_str(label);
                        out.push_str(&close);
                        continue;
                    }
                }
                Event::DocType(_) => return Err("unsupported XML".into()),
                Event::Eof => break,
                _ => {}
            }
            if let Some(decoded) = decoded {
                let edit = self.next;
                if let Some(clean) = self.part(&decoded) {
                    if cell.as_ref().is_some_and(|c| c.2) {
                        scalar_label = Some(self.edits[edit].2);
                    }
                    out.push_str(&escape(clean));
                    continue;
                }
            }
            out.push_str(raw);
            if self.text.len() > super::MAX_TEXT {
                return Err("office text limit".into());
            }
        }
        self.separator('\n');
        Ok(out)
    }
}

fn relevant(name: &str, mime: &str) -> bool {
    name.ends_with(".xml")
        && match mime {
            DOCX => name.starts_with("word/"),
            XLSX => {
                name.starts_with("xl/worksheets/")
                    || name == "xl/sharedStrings.xml"
                    || name.starts_with("xl/comments")
            }
            PPTX => {
                name.starts_with("ppt/slides/")
                    || name.starts_with("ppt/notesSlides/")
                    || name.starts_with("ppt/comments/")
            }
            ODT => name == "content.xml",
            _ => false,
        }
}
fn process(
    data: &[u8],
    mime: &str,
    walk: &mut Walk,
    mut writer: Option<&mut ZipWriter<Cursor<Vec<u8>>>>,
    residual: Option<&aho_corasick::AhoCorasick>,
) -> Result<()> {
    let mut archive = ZipArchive::new(Cursor::new(data))?;
    if archive.len() > 2048 {
        return Err("too many entries".into());
    }
    let mut remaining = 64usize << 20;
    let mut names = HashSet::new();
    for i in 0..archive.len() {
        let file = archive.by_index(i)?;
        let name = file.name().to_owned();
        if file.enclosed_name().is_none() || !names.insert(name.clone()) {
            return Err("invalid entry".into());
        }
        let is_xml = relevant(&name, mime);
        if !is_xml && writer.is_none() {
            continue;
        }
        let mut part = vec![];
        file.take(remaining as u64 + 1).read_to_end(&mut part)?;
        remaining = remaining.checked_sub(part.len()).ok_or("archive limit")?;
        if is_xml {
            part = walk.xml(std::str::from_utf8(&part)?, mime)?.into_bytes();
        }
        // A visible email can also be the target of a hyperlink. Never
        // return a known literal in an unedited relationship or XML attribute.
        if (name.ends_with(".xml") || name.ends_with(".rels"))
            && residual.is_some_and(|matcher| matcher.is_match(&part))
        {
            return Err("finding remains in package metadata".into());
        }
        if let Some(w) = writer.as_deref_mut() {
            let mut opts = SimpleFileOptions::default();
            if name == "mimetype" {
                opts = opts.compression_method(zip::CompressionMethod::Stored);
            }
            if name.ends_with('/') {
                w.add_directory(name, opts)?;
            } else {
                w.start_file(name, opts)?;
                w.write_all(&part)?;
            }
        }
    }
    Ok(())
}
pub fn extract(data: &[u8], mime: &str) -> Result<String> {
    let mut walk = Walk::default();
    process(data, mime, &mut walk, None, None)?;
    Ok(walk.text)
}
pub fn render(data: &[u8], mime: &str, hits: &[Hit]) -> Result<Vec<u8>> {
    let mut writer = ZipWriter::new(Cursor::new(vec![]));
    let mut walk = Walk {
        edits: replacements(hits),
        ..Default::default()
    };
    let metadata = aho_corasick::AhoCorasick::new(
        hits.iter()
            .filter(|h| h.text_snippet.len() >= 6)
            .map(|h| &h.text_snippet),
    )?;
    process(data, mime, &mut walk, Some(&mut writer), Some(&metadata))?;
    if walk.emitted != walk.edits.len() {
        return Err("unmapped finding".into());
    }
    let result = writer.finish()?.into_inner();
    let text = extract(&result, mime)?;
    let matcher = aho_corasick::AhoCorasick::new(hits.iter().map(|h| &h.text_snippet))?;
    if matcher.is_match(&text) {
        return Err("residual finding".into());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Scanner;
    fn round_trip(mime: &str, name: &str, xml: &str) -> String {
        let mut z = ZipWriter::new(Cursor::new(vec![]));
        z.start_file(name, SimpleFileOptions::default()).unwrap();
        z.write_all(xml.as_bytes()).unwrap();
        z.start_file("unrelated.xml", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"<style/>").unwrap();
        let raw = z.finish().unwrap().into_inner();
        let text = extract(&raw, mime).unwrap();
        let (_, hits) = Scanner::default().scan(&text, "media:test", &mut [0.; 5]);
        assert!(!hits.is_empty());
        let result = render(&raw, mime, &hits).unwrap();
        let mut z = ZipArchive::new(Cursor::new(result)).unwrap();
        let mut out = String::new();
        z.by_name("unrelated.xml")
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "<style/>");
        out.clear();
        z.by_name(name).unwrap().read_to_string(&mut out).unwrap();
        out
    }
    #[test]
    fn split_runs_inside_table() {
        let out = round_trip(
            DOCX,
            "word/document.xml",
            "<w:tbl><w:p><w:r><w:t>你好 &amp; maya@</w:t></w:r><w:r><w:t>example.org</w:t></w:r></w:p></w:tbl>",
        );
        assert_eq!(
            out,
            "<w:tbl><w:p><w:r><w:t>你好 &amp; [EMAIL_ADDRESS]</w:t></w:r><w:r><w:t></w:t></w:r></w:p></w:tbl>"
        );
    }
    #[test]
    fn numeric_cell_becomes_text_and_keeps_style() {
        let out = round_trip(
            XLSX,
            "xl/worksheets/sheet2.xml",
            r#"<row><c r="B3" s="2" t="n"><v>4111111111111111</v></c><c r="C3"><f>SUM(A1:A2)</f><v>6</v></c></row>"#,
        );
        assert!(
            out.contains(
                r#"<c r="B3" s="2" t="inlineStr"><is><t>[CREDIT_CARD_REDACTED]</t></is></c>"#
            ),
            "{out}"
        );
        assert!(out.contains("<f>SUM(A1:A2)</f><v>6</v>"));
    }
}
