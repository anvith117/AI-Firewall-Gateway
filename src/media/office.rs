use super::{DOCX, ODT, PPTX, Result, XLSX};
use quick_xml::{
    Reader,
    escape::{escape, unescape},
    events::Event,
};
use std::io::{Cursor, Read, Write};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

pub fn extract(data: &[u8], mime: &str) -> Result<String> {
    let mut archive = ZipArchive::new(Cursor::new(data))?;
    if archive.len() > 2048 {
        return Err("too many entries".into());
    }
    let mut remaining = 32usize << 20;
    let mut text = String::new();
    for i in 0..archive.len() {
        let file = archive.by_index(i)?;
        let name = file.name();
        let relevant = match mime {
            DOCX => name.starts_with("word/"),
            XLSX => {
                name.starts_with("xl/worksheets/")
                    || name == "xl/sharedStrings.xml"
                    || name.starts_with("xl/comments")
            }
            PPTX => name.starts_with("ppt/slides/") || name.starts_with("ppt/notesSlides/"),
            ODT => name == "content.xml",
            _ => false,
        };
        if !relevant || !name.ends_with(".xml") {
            continue;
        }
        let mut xml = String::new();
        file.take(remaining as u64 + 1).read_to_string(&mut xml)?;
        remaining = remaining.checked_sub(xml.len()).ok_or("archive limit")?;
        let mut reader = Reader::from_str(&xml);
        let mut inside = 0usize;
        loop {
            match reader.read_event()? {
                Event::Start(tag)
                    if matches!(tag.local_name().as_ref(), b"t" | b"v" | b"f")
                        || mime == ODT && tag.local_name().as_ref() == b"p" =>
                {
                    inside += 1
                }
                Event::Text(s) if inside > 0 => text.push_str(&s.decode()?),
                Event::CData(s) if inside > 0 => text.push_str(&s.decode()?),
                Event::GeneralRef(s) if inside > 0 => {
                    text.push_str(&unescape(&format!("&{};", s.decode()?))?)
                }
                Event::End(tag) => {
                    let local = tag.local_name();
                    let key = local.as_ref();
                    if matches!(key, b"t" | b"v" | b"f") || mime == ODT && key == b"p" {
                        inside = inside.saturating_sub(1);
                    }
                    if matches!(key, b"p" | b"row" | b"si") {
                        text.push('\n');
                    }
                    if matches!(key, b"c" | b"f") {
                        text.push('\t');
                    }
                }
                Event::DocType(_) => return Err("unsupported XML".into()),
                Event::Eof => break,
                _ => {}
            }
        }
        text.push('\n');
    }
    Ok(text)
}

pub fn render(text: &str, mime: &str) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let mut write = |name: &str, xml: &str| -> Result<()> {
        zip.start_file(name, SimpleFileOptions::default())?;
        zip.write_all(xml.as_bytes())?;
        Ok(())
    };
    let rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let pkg = "http://schemas.openxmlformats.org/package/2006/relationships";
    let (main, kind, extra) = if mime == DOCX {
        let paragraphs = text
            .lines()
            .map(|s| {
                format!(
                    r#"<w:p><w:r><w:t xml:space="preserve">{}</w:t></w:r></w:p>"#,
                    escape(s)
                )
            })
            .collect::<String>();
        write(
            "word/document.xml",
            &format!(
                r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{paragraphs}</w:body></w:document>"#
            ),
        )?;
        ("word/document.xml", "wordprocessingml.document", "")
    } else {
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let mut rows = String::new();
        for line in text.lines() {
            rows.push_str("<row>");
            for cell in line.trim_end_matches('\t').split('\t') {
                rows.push_str(&format!(
                    r#"<c t="inlineStr"><is><t>{}</t></is></c>"#,
                    escape(cell)
                ));
            }
            rows.push_str("</row>");
        }
        write(
            "xl/worksheets/sheet1.xml",
            &format!(r#"<worksheet xmlns="{ns}"><sheetData>{rows}</sheetData></worksheet>"#),
        )?;
        write(
            "xl/workbook.xml",
            &format!(
                r#"<workbook xmlns="{ns}" xmlns:r="{rel}"><sheets><sheet name="Sanitized" sheetId="1" r:id="rId1"/></sheets></workbook>"#
            ),
        )?;
        write(
            "xl/_rels/workbook.xml.rels",
            &format!(
                r#"<Relationships xmlns="{pkg}"><Relationship Id="rId1" Type="{rel}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#
            ),
        )?;
        (
            "xl/workbook.xml",
            "spreadsheetml.sheet",
            r#"<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>"#,
        )
    };
    write(
        "_rels/.rels",
        &format!(
            r#"<Relationships xmlns="{pkg}"><Relationship Id="rId1" Type="{rel}/officeDocument" Target="{main}"/></Relationships>"#
        ),
    )?;
    write(
        "[Content_Types].xml",
        &format!(
            r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/{main}" ContentType="application/vnd.openxmlformats-officedocument.{kind}.main+xml"/>{extra}</Types>"#
        ),
    )?;
    Ok(zip.finish()?.into_inner())
}
