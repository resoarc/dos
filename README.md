# DØS / ResoArc

v0.9 Developer Preview — 独立監査前のレビュー募集版

DØS is the data-management project used by UNØ. This initial source-review snapshot contains the standalone Rust encrypted-v2 format inspector. It is read-only and structural: it does not perform authenticated decryption, guarantee integrity, or provide a standalone production database. The integrated runtime is planned for the companion [UNØ repository](https://github.com/resoarc/uno).

```sh
cargo test --manifest-path rust/d0s-core/Cargo.toml
```

Use synthetic data in isolated local environments only. No production use, confidential data, public listener or independent security certification. The full standalone engine and installers are not included in this initial snapshot.

レビュー募集: https://github.com/resoarc/resoarc-site/issues/120

Private security reporting: resoarc0001@gmail.com. Do not send working credentials or confidential data. License: Apache-2.0 for original contributions; see LICENSE and NOTICE.
