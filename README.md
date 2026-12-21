# Placer

![Placer logo](assets/placer.svg)

Security-centric minimum viable configuration management.

Placer distributes bundles of configuration files and installs them according to
policy on each host. That policy names the permitted destinations, the pack that
supplies each file, its owner and permissions, and commands to run before and
after replacement.

## Status

Placer is a development prototype, dating back to 2018 where iqlusion was
running it in production, but this open source implementation has diverged.

The existing pack schema and keyring representation are retained. A pack format
redesign is separate work. Tests cover the current implementation and fixed
fixtures; compatibility with recovered production packs still needs validation.

## Components

| Crate | Responsibility |
| --- | --- |
| `placer` | Host agent: reads local policy and installs files. |
| `placer-pack` | Pack library and publisher CLI: creates packs and manages publisher and verifier keyrings. |
| `placer-source-http` | Separate worker: polls configured HTTP(S) resources and sends packs to the agent over pipes. |

The agent starts its source worker with the configured Unix user and group. This
separates downloading from file placement. It is not a complete process sandbox.
Keep the source executable beside the agent executable.

The HTTP worker polls resources independently, uses conditional requests when an
ETag is available, and suppresses identical content. Requests have a 10-second
connection timeout and a 30-second overall timeout. Each pack response is limited
to 1 MiB. Failed downloads are retried after a randomized delay.

Each file follows this sequence:

1. Match its path and pack name against the host's local configuration.
2. Compare its content with the existing destination.
3. Stage changed content beside the destination and apply the configured owner
   and permissions.
4. Run before-hooks against the staging file. A failed before-hook prevents that
   file from replacing the destination.
5. Replace the destination, then run after-hooks against the installed file.

Hook arguments equal to `%f` are replaced with the relevant pathname. Hooks run
under their own configured user and group, with EOF on stdin. Each hook has a
`timeout-seconds` setting, defaulting to 30. Use foreground commands whose children
remain in the assigned process group; a timeout terminates that group and reports
a hook failure. Increase the timeout explicitly for commands that need longer.

Replacement is per file: a pack is not a transaction across multiple files, and an
after-hook failure does not restore the previous content.

## Build and check

Use Rust 1.91 or later on a Unix host. CI checks Linux on stable Rust and the
minimum supported Rust version, plus stable Rust on macOS. No Protocol Buffers
compiler is required.

```sh
cargo build --locked --workspace --release
cargo test --locked --workspace --all-targets
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
typos
```

The release build produces all three executables in `target/release`. The
`placer-pack` library also supports builds without its CLI:

```sh
cargo test --locked -p placer-pack --lib --no-default-features
cargo test --locked -p placer-pack --lib --no-default-features --features signer
cargo test --locked -p placer-pack --lib --no-default-features --features keyrings
```

## Create a pack

This example builds a pack for `/etc/my-service/config.toml`. It writes local
publisher files and does not install anything into `/etc`.

```sh
mkdir -p staging/etc/my-service
printf '%s\n' 'enabled = true' > staging/etc/my-service/config.toml

target/release/placer-pack keygen signing-keyring.toml
target/release/placer-pack export --config signing-keyring.toml verify-keyring.toml
target/release/placer-pack create \
  --config signing-keyring.toml \
  -C staging \
  --file service.pack \
  etc/my-service/config.toml
```

Paths beneath the `-C` directory become absolute destination paths in the pack.
The host must separately permit each destination in its configuration. The
publisher keyring stays with the publisher; the exported verifier keyring belongs
on hosts that consume those packs. Both keyrings contain secret material.

Publish the pack at an HTTP(S) URL, configure that URL under
`[sources.http.packs]`, and give each managed file the corresponding pack name.
See [placer.toml.example] for the host configuration schema.

## Run the host agent

Configure existing Unix accounts for the source and hooks, and ensure the parent
directories of managed files exist. The agent needs permission to replace those
files and set their ownership. System configuration usually requires running the
agent as root.

Validate the host configuration and keyrings before starting the agent:

```sh
target/release/placer --config /etc/placer/placer.toml --check
target/release/placer --config /etc/placer/placer.toml
```

The check command validates configuration, keyrings, accounts, and target paths
without starting a source worker or placing files. Keep executable directories,
destination directories, and local policy under administrator control. Use a
service manager to supervise the long-running agent; this
repository does not yet provide an installation package or service unit.

## Operational boundaries

- Only the `http` source type is supported. One HTTP worker handles its configured
  resources concurrently.
- File placement reacts to newly fetched packs. Continuous drift detection and
  repair are not implemented. Identical content skips replacement, metadata
  repair, and hooks.
- There is no persistent pack cache, quarantine, or durable rollback history.
  Legacy `cache`, `quarantine`, and file logging settings are accepted with a
  warning but have no effect. Logs go to stderr.
- Before-hooks can reject a staged file; after-hooks report failure after that
  file has already been installed. Plan service-specific validation accordingly.
- The pack CLI currently uses software signing keys. The historical optional
  YubiHSM dependency had no provider implementation and has been removed.

## Next work

The immediate goal is a small, testable configuration delivery tool. Useful next
steps are supervised worker restart, explicit reconciliation behavior, durable
deployment history, service packaging, and integration tests against representative
host configurations. Changes to the pack format need an explicit migration plan
and historical fixtures.

For Laissez, a first integration could distribute public trust bundles and service
configuration through locally configured destinations and validation hooks. Keep
that integration separate from the build and runtime refresh so its deployment
requirements can be reviewed on their own.

[placer.toml.example]: placer.toml.example
