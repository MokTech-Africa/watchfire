# Certigniter Watchfire

Watchfire is the verification backup server for Certigniter Enterprise. It
keeps a signed copy of an organization's verification records on the
organization's own servers. When Certigniter is down, it serves the
certificates' verification pages, so every certificate that prints the
organization's verification domain still opens and verifies.

It holds no signing keys. Every record is signed by Certigniter, chained, and
checked before it is kept or served.

- **Running it, configuring it and its commands:** [watchfire/README.md](watchfire/README.md)
- **Building your own backup server:** [docs/backup-specification.md](docs/backup-specification.md)
- **Reporting a vulnerability:** [SECURITY.md](SECURITY.md)

## What is here

| Path | What it is |
| --- | --- |
| `watchfire/` | The server: a Laravel for Rust app on SQLite, PostgreSQL or MySQL |
| `crates/verification-export/` | Signed records, the change chain and the signed head, as Certigniter writes them and a backup checks them |
| `crates/ledger/` | XRP Ledger anchoring and Merkle proofs |
| `crates/trust/` | Signatures, DID documents and Open Badges credentials |

## Building and testing

You need Rust 1.99 or later.

```sh
cargo build --release -p certigniter-watchfire
cargo test --workspace
```

Tests run on in-memory SQLite. To run them on PostgreSQL or MySQL, set
`WATCHFIRE_TEST_DATABASE_URL`, for example
`postgres://postgres:password@127.0.0.1:5432/watchfire`.

The Docker image builds from the repository root:

```sh
docker build -f watchfire/Dockerfile -t certigniter-watchfire .
```

## Licence

Watchfire (`watchfire/`) is licensed under either of the
[Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT),
at your option. The crates in `crates/` are licensed under the MIT license.
