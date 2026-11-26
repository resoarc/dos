# DØS / ResoArc

**v0.9 Developer Preview — 独立監査前のレビュー募集版**

DØS is an experimental append-only data-management engine. This standalone source-review snapshot includes a Node.js local encrypted-v2 storage prototype, atomic conditional writes, namespace snapshots, a scoped store API, synthetic tests and a Rust read-only structural inspector. No external npm packages are required by this selected JavaScript snapshot.

## Try locally

Node.js 20 or later:

```sh
npm test
npm run demo
```

The demo creates a temporary synthetic database, exercises the scoped store and cleans up. The original legacy plaintext engine is included for compatibility tests only; never use it for new or sensitive data. The Rust inspector checks structure, not authenticated decryption or integrity:

```sh
cargo test --manifest-path rust/d0s-core/Cargo.toml
```

Internal Windows acceptance of the selected JS source: 73 passed, 0 failed, 3 skipped (76 total); synthetic demo passed. These results are not independent certification. The standalone off-host Witness, external key custody, operator/recovery tooling and full deployment system are outside this snapshot. Do not use real data, production deployments, secrets or public-facing servers. No signed executable is distributed here.

Integrated Rust runtime: https://github.com/resoarc/uno
Review discussion: https://github.com/resoarc/resoarc-site/issues/120
Project site: https://un0.resoarc.com/

Private security reports: resoarc0001@gmail.com; do not post vulnerability details publicly or send confidential data or working credentials.

Original project contributions: Apache-2.0; see LICENSE and NOTICE. This is a source-review snapshot, not a production database release.
