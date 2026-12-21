# placer-source-http

Placer's low-privilege source worker downloads packs over HTTP or HTTPS. The
installer launches it as a separate process and supplies the resource list over
stdin. It is a transport worker; the installer verifies and decrypts packs before
placing any files.

Each URL has an asynchronous polling task. All tasks share one HTTP client and
connection pool, with a 10-second connection timeout and a 30-second request
timeout. Polls are separated by a randomly selected delay of 1 through 14 seconds.
Fetch failures are reported on stderr and retried on the next poll. HTTPS uses
rustls with platform certificate verification.

Successful responses are limited to `placer_pack::MAX_PACK_SIZE`, currently
1,048,576 bytes. The limit applies to streamed bodies as well as declared
`Content-Length` values. Four completed updates can wait in the output queue;
each active worker can also hold its own bounded response. A single writer emits
complete frames, preserving the protocol when several downloads finish together.

## Pipe protocol

The worker first writes and flushes a greeting:

```text
OK placer-source-http 0.0.1 started
```

The parent sends one HTTP(S) URL per line, ending the list with a blank line.
An input line may contain at most 4,097 bytes, including its newline. URLs cannot
contain whitespace. The worker preserves each URL's original spelling in output
frames so the parent can match it to the corresponding configured pack.

Each changed resource produces a frame:

```text
<decimal byte length> <original resource URL>\n
<exactly that many bytes>\n
```

The body can contain arbitrary bytes, including newlines. Consumers must use the
length field to read it, then consume the final newline. Diagnostics only go to
stderr. A closed output pipe terminates the worker instead of silently losing
updates.

The worker sends `If-None-Match` when a previous complete response included an
ETag and suppresses repeated bodies using their SHA-256 digest. Cache state is
updated only after a complete successful download, and is kept only in memory.
This suppression does not implement local file integrity monitoring: it reports
new remote bodies, rather than checking whether an installed file has changed.

## Tests

From the repository root:

```sh
cargo test --locked -p placer-source-http
```

The tests use local HTTP servers. They exercise concurrent polling of multiple
resources, binary frame serialization, conditional requests, truncated downloads,
size boundaries, input validation, and output-pipe failures. `test.sh` runs the
same suite without contacting external services.
