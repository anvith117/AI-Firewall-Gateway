#!/bin/sh
# Download only the tested ONNX graphs and tokenizer files. No remote code.
set -eu
dest="${1:-models/external}"
mkdir -p "$dest/intent" "$dest/ner"
fetch() {
    path="$dest/$1"
    url="https://huggingface.co/$2/resolve/main/$3"
    if [ ! -f "$path" ]; then
        tmp=$(mktemp "$path.XXXXXX")
        trap 'rm -f "$tmp"' EXIT
        curl --fail --location --proto '=https' --retry 2 "$url" -o "$tmp"
        printf '%s  %s\n' "$4" "$tmp" | sha256sum -c -
        mv "$tmp" "$path"
        trap - EXIT
    fi
    printf '%s  %s\n' "$4" "$path" | sha256sum -c -
}
fetch intent/tokenizer.json protectai/deberta-v3-base-prompt-injection-v2 tokenizer.json f0a66ad0d735d8dca9ecac4ff50fcdef4bb6adbadd2941a926844844d2c2059b
fetch intent/model.onnx protectai/deberta-v3-base-prompt-injection-v2 onnx/model.onnx f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c
fetch ner/tokenizer.json knowledgator/gliner-pii-base-v1.0 tokenizer.json ee028763434d18611c1c36356ea1d050e90a9fa94ede57fac48b39f85f818ad1
fetch ner/model.onnx knowledgator/gliner-pii-base-v1.0 onnx/model.onnx c6ccec44625d46bfe3191152e41d6564b69bc9d4313b7f3e419e8372679e9fed
