#!/bin/sh

# Run the HTTP worker regression suite against local test servers.
set -eu
cd "$(dirname "$0")/.."
cargo test --locked -p placer-source-http
