FROM rust:1-trixie AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY models/intent.f32 models/intent.json models/rules.json models/
COPY app/static/ app/static/
RUN cargo build --locked --release --bin promptguard

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates poppler-utils mupdf-tools tesseract-ocr tesseract-ocr-eng fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/promptguard
COPY --from=build /build/target/release/promptguard /usr/local/bin/promptguard
ENV PROMPTGUARD_PRODUCTION=true PROMPTGUARD_MODE=inspect HOST=0.0.0.0 PORT=8000 \
    AUDIT_DB_PATH=/var/lib/promptguard/audit.db
USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/promptguard"]
