# placer-pack

Creates encrypted and signed packs of files to be placed by Placer.

Build the workspace from the repository root with `cargo build --workspace --locked`.
The `placer-pack` binary provides `keygen`, `export`, and `create` commands; run
`placer-pack --help` or see the root README for a complete example.

## Library features

The default `cli` feature includes all command-line and keyring functionality.
Disable default features for a reader that can verify and decrypt existing packs.
The `signer` feature adds pack creation and signing. The `keyrings` feature adds
TOML keyring loading and generation and enables `signer`.

The old `yubihsm-provider` feature only enabled an unused dependency. It has been
removed; this implementation uses Signatory's software Ed25519 provider.

## Pack format

This refresh retains the `placer-pack:v0.1` magic string, protobuf field numbers,
KeyURI encodings, HKDF-SHA-256 derivation, AES-256-SIV encryption, and Ed25519
signatures. Timestamp conversion explicitly keeps the `tai64` 0.2 convention
used by the original format. The original schema is in `protos/`; the matching
`prost::Message` types are checked in, so builds do not require `protoc`.

Tests cover fixed protobuf encodings, the legacy timestamp offset, and the
create/sign/encrypt/read path. These tests do not substitute for comparison
against packs exported by an existing deployment before rollout.
