# Contributing

Use the toolchain in [Installation](INSTALLATION.md) with Rustfmt and Clippy.
From the repository root, run the relevant checks before submitting a change:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Keep `Cargo.lock` changes tied to intentional dependency changes. Unit tests
belong alongside the modules they cover; CLI workflows belong in `tests/`.
Use temporary directories, synthetic evidence, loopback listeners and mocked
advisory providers. Never make routine tests depend on live hosts, public APIs,
real credentials or privileged access. Keep generated files out of `.git`
and do not use existing scope or source files as output paths.

Preserve scope enforcement, cancellation and evidence provenance. Add regression
coverage for rejected or expired scope, invalid or mismatched inputs, and
unsafe output paths when touching those boundaries. Keep offline commands
offline. When changing a CLI flag or output, update its help and the relevant
[operator guide](USAGE.md). Use the [private reporting guidance](SECURITY.md)
for security issues.

## Loopback benchmark

From the repository root:

```sh
cargo bench --locked --bench loopback
```

Keep the workload on loopback. For comparable runs, record the source revision,
Rust version, OS/kernel (including WSL if used), hardware, fixture settings and
repeated measurements. Do not present local timings as network throughput.
