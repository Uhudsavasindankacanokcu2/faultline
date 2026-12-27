FROM rust:1.86-slim AS builder
WORKDIR /src
COPY . .
RUN cargo build --release

FROM gcr.io/distroless/cc-debian12
COPY --from=builder /src/target/release/faultline /usr/local/bin/faultline
ENTRYPOINT ["/usr/local/bin/faultline"]
