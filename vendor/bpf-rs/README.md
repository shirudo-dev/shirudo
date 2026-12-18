# Rust BPF tools

`bpf-progs` provides Rust APIs for BPF programs. `bpf-btf` reads kernel
BTF and generates declarations, `bpf-shim` generates C accessors and
`bpf-build` compiles and links programs. The host tools use system libelf.
Build the workspace offline with `cargo build --offline --locked`.
