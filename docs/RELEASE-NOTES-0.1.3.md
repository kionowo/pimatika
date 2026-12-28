# PimaTika 0.1.3

The in-process Rust binding and release wheel matrix now include CPython
3.14, alongside 3.11, 3.12 and 3.13. The naZelo integration accepts 3.12–3.14
with naZelo >=0.1.1 and PimaTika >=0.1.3. The Kubernetes exporter follows
the same integration requirements. No permit, signature or enforcement
contract changes are required.

The release builds and exercises each CPython wheel on its target platform.

Version 0.1.2 was tagged but not published. This release adds only a
non-functional test module relocation to satisfy the newer Rust Clippy lint;
all runtime code and test assertions are unchanged.
