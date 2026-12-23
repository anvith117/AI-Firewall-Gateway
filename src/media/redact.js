// MuPDF's mutool run interface. Targets come from Rust in page order.
var doc = new PDFDocument('input.pdf');
var targets = JSON.parse(read('targets.json'));
if (targets.length !== doc.countPages()) throw Error('Page count mismatch');

function redactPage(page, edits) {
    var labels = [], blank = false;
    var text = page.toStructuredText();
    for (var i = 0; i < edits.length; i++) {
        var matches = text.search(edits[i][0]);
        if (!matches.length) { blank = true; break; }
        for (var j = 0; j < matches.length; j++) {
            var mark = page.createAnnotation('Redact');
            mark.setQuadPoints(matches[j]);
            mark.update();
            var q = matches[j][0];
            labels.push([q[0],q[1],q[2],q[7],edits[i][1]]);
        }
    }
    // An OCR-only or unlocatable finding must never leave the original pixels.
    if (blank) {
        var whole = page.createAnnotation('Redact');
        whole.setRect(page.getBounds());
        whole.update();
        labels = [];
    }
    page.applyRedactions(false, 2, 0, 0);
    for (var k = 0; k < labels.length; k++) {
        var box = labels[k];
        var size = Math.min(9, (box[3]-box[1])*0.7, (box[2]-box[0])/box[4].length);
        if (size < 1) continue;
        var tag = page.createAnnotation('FreeText');
        tag.setRect(box.slice(0,4));
        tag.setContents(box[4]);
        tag.setDefaultAppearance('Helv',size,[0,0,0]);
        tag.setBorderWidth(0);
        tag.update();
    }
}
for (var p = 0; p < targets.length; p++) {
    if (targets[p].length) redactPage(doc.loadPage(p),targets[p]);
}
doc.save('clean.pdf','garbage=4,compress');
