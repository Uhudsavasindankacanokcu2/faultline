# Contributing

`faultline` is intentionally kept at zero external crates so builds remain fast, reproducible, and offline-friendly.

Before opening a pull request:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
./target/release/faultline selftest
```

Add a deterministic test case in `src/selftest.rs` for every new parser rule, HAR check, or Drain clustering edge case.
