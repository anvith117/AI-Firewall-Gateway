use super::{Result, run};
use lopdf::{
    Document, Object, Stream,
    content::{Content, Operation},
    dictionary,
};
pub fn extract(bytes: &[u8]) -> Result<String> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    std::fs::write(dir.join("input.pdf"), bytes)?;
    let text = run(dir, "pdftotext", &["-enc", "UTF-8", "input.pdf", "-"])?;
    let mut out = String::new();
    for (i, page) in text.split_terminator('\x0c').enumerate() {
        if i >= 100 {
            return Err("page limit".into());
        }
        if page.trim().is_empty() {
            if i >= 20 {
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
                return Err("unreadable PDF page".into());
            }
            out.push_str(&ocr);
        } else {
            out.push_str(page);
        }
        out.push('\n');
        if out.len() > super::MAX_TEXT {
            return Err("too much text".into());
        }
    }
    Ok(out)
}
pub fn render(text: &str) -> Result<Vec<u8>> {
    let mut doc = Document::with_version("1.5");
    let root = doc.new_object_id();
    let font =
        doc.add_object(dictionary! {"Type"=>"Font","Subtype"=>"Type1","BaseFont"=>"Courier"});
    let resources = doc.add_object(dictionary! {"Font"=>dictionary!{"F1"=>font}});
    let mut kids = Vec::<Object>::new();
    let mut rows = vec![];
    for line in text.lines() {
        let ascii: Vec<_> = line
            .chars()
            .map(|c| if c.is_ascii_graphic() { c as u8 } else { b' ' })
            .collect();
        rows.extend(ascii.chunks(88).map(|s| s.to_vec()));
    }
    for chunk in rows.chunks(56) {
        let mut operations = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 10.into()]),
            Operation::new("Td", vec![30.into(), 800.into()]),
        ];
        for line in chunk {
            operations.push(Operation::new(
                "Tj",
                vec![Object::string_literal(line.clone())],
            ));
            operations.push(Operation::new("Td", vec![0.into(), (-14).into()]));
        }
        operations.push(Operation::new("ET", vec![]));
        let stream = doc.add_object(Stream::new(
            dictionary! {},
            Content { operations }.encode()?,
        ));
        kids.push(
            doc.add_object(dictionary! {"Type"=>"Page","Parent"=>root,"Contents"=>stream})
                .into(),
        );
    }
    let n = kids.len() as i64;
    doc.objects.insert(root,dictionary!{"Type"=>"Pages","Kids"=>kids,"Count"=>n,"Resources"=>resources,"MediaBox"=>vec![0.into(),0.into(),595.into(),842.into()]}.into());
    let catalog = doc.add_object(dictionary! {"Type"=>"Catalog","Pages"=>root});
    doc.trailer.set("Root", catalog);
    let mut out = vec![];
    doc.save_to(&mut out)?;
    Ok(out)
}
