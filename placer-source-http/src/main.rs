//! Fetch Placer packs with one asynchronous polling task per HTTP(S) resource.
//!
//! Workers share a connection pool and send bounded downloads through a bounded
//! channel. A single writer emits each complete pipe frame, so simultaneous
//! downloads cannot interleave their headers or bodies on stdout.

#![deny(missing_docs, unsafe_code, unused_import_braces, unused_qualifications)]

use anyhow::{Context, Result, bail, ensure};
use placer_pack::MAX_PACK_SIZE;
use reqwest::header::{CACHE_CONTROL, ETAG, HeaderValue, IF_NONE_MATCH};
use reqwest::{Client, StatusCode, Url};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::io::{self, AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// Maximum input line size, including its optional newline.
const MAX_URL_LINE_SIZE: usize = 4_097;

/// At most this many completed downloads can wait for the output pipe.
const PENDING_PACKS: usize = 4;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut stdout = io::stdout();
    stdout
        .write_all(
            format!(
                "OK placer-source-http {} started\n",
                env!("CARGO_PKG_VERSION")
            )
            .as_bytes(),
        )
        .await?;
    stdout.flush().await?;

    let urls = read_urls(&mut io::BufReader::new(io::stdin())).await?;
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .context("could not initialize HTTP client")?;

    run_sources(urls, client, &mut stdout).await
}

/// Read the parent's resource list without allowing an unbounded protocol line.
async fn read_urls(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<String>> {
    let mut urls = Vec::new();

    loop {
        let mut line = String::new();
        (&mut *reader)
            .take((MAX_URL_LINE_SIZE + 1) as u64)
            .read_line(&mut line)
            .await
            .context("could not read resource URL from stdin")?;
        ensure!(
            line.len() <= MAX_URL_LINE_SIZE,
            "resource URL line exceeds {MAX_URL_LINE_SIZE} bytes"
        );

        let url = line.trim_end_matches(['\r', '\n']);
        if url.is_empty() {
            return Ok(urls);
        }

        // Preserve the parent's exact spelling in output frames: it uses this
        // string to map each response back to its locally configured pack name.
        ensure!(
            !url.chars().any(char::is_whitespace),
            "resource URL contains whitespace"
        );
        let parsed = Url::parse(url).context("invalid resource URL")?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "resource URL must use HTTP or HTTPS"
        );
        urls.push(url.to_owned());
    }
}

/// Poll all resources concurrently while one task owns the output stream.
async fn run_sources(
    urls: Vec<String>,
    client: Client,
    output: &mut (impl AsyncWrite + Unpin),
) -> Result<()> {
    let (sender, mut updates) = mpsc::channel(PENDING_PACKS);
    let mut workers = JoinSet::new();

    for url in urls {
        workers.spawn(worker_loop(
            Resource::new(url),
            client.clone(),
            sender.clone(),
        ));
    }
    drop(sender);

    loop {
        tokio::select! {
            Some(result) = workers.join_next() => {
                result.context("HTTP polling worker failed")?;
                bail!("HTTP polling worker stopped unexpectedly");
            }
            Some(frame) = updates.recv() => write_frame(output, &frame).await?,
            else => return Ok(()),
        }
    }
}

/// One complete resource update awaiting delivery to the parent process.
struct Frame {
    url: String,
    body: Vec<u8>,
}

/// Emit a complete length-prefixed frame, including its final newline.
async fn write_frame(output: &mut (impl AsyncWrite + Unpin), frame: &Frame) -> Result<()> {
    output
        .write_all(format!("{} {}\n", frame.body.len(), frame.url).as_bytes())
        .await?;
    output.write_all(&frame.body).await?;
    output.write_all(b"\n").await?;
    output.flush().await?;
    Ok(())
}

async fn worker_loop(mut resource: Resource, client: Client, sender: mpsc::Sender<Frame>) {
    loop {
        match resource.fetch(&client).await {
            Ok(Some(body)) => {
                let frame = Frame {
                    url: resource.url.clone(),
                    body,
                };
                if sender.send(frame).await.is_err() {
                    return;
                }
            }
            Ok(None) => {}
            Err(error) => eprintln!("error fetching {}: {error:#}", resource.url),
        }

        // Retain the original 1..15 second polling jitter without blocking the
        // runtime thread while other resources are downloading or being written.
        let delay = Duration::from_secs(rand::random_range(1..15));
        tokio::time::sleep(delay).await;
    }
}

struct Resource {
    etag: Option<HeaderValue>,
    url: String,
    sha256: Option<[u8; 32]>,
}

impl Resource {
    fn new(url: String) -> Self {
        Self {
            etag: None,
            url,
            sha256: None,
        }
    }

    async fn fetch(&mut self, client: &Client) -> Result<Option<Vec<u8>>> {
        let mut request = client.get(&self.url);
        if let Some(etag) = &self.etag {
            request = request
                .header(CACHE_CONTROL, "max-age=0")
                .header(IF_NONE_MATCH, etag);
        }

        let mut response = request.send().await?;
        match response.status() {
            StatusCode::NOT_MODIFIED => {
                ensure!(
                    self.sha256.is_some(),
                    "received HTTP 304 before downloading a pack"
                );
                return Ok(None);
            }
            StatusCode::OK => {}
            status => bail!("unexpected HTTP status: {status}"),
        }

        // Content-Length can reject an oversized response early. Counting actual
        // chunks also enforces the same limit when the header is absent.
        if let Some(length) = response.content_length() {
            ensure!(
                length <= MAX_PACK_SIZE as u64,
                "pack exceeds {MAX_PACK_SIZE} bytes"
            );
        }
        let etag = response.headers().get(ETAG).cloned();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() <= MAX_PACK_SIZE - body.len(),
                "pack exceeds {MAX_PACK_SIZE} bytes"
            );
            body.extend_from_slice(&chunk);
        }

        // Commit cache state only after the complete response has arrived. A
        // failed download must not make a retry conditional on an unseen body.
        let hash = Sha256::digest(&body).into();
        let unchanged = self.sha256 == Some(hash);
        self.etag = etag;
        self.sha256 = Some(hash);

        Ok((!unchanged).then_some(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    fn test_client() -> Client {
        Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap()
    }

    async fn read_request(stream: &mut TcpStream) -> String {
        let mut reader = io::BufReader::new(stream);
        let mut request = String::new();
        loop {
            let previous_length = request.len();
            assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
            if &request[previous_length..] == "\r\n" {
                return request;
            }
        }
    }

    fn response(body: &[u8], etag: Option<&str>) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some(etag) = etag {
            response.push_str(&format!("ETag: {etag}\r\n"));
        }
        response.push_str("\r\n");
        let mut bytes = response.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    async fn serve_responses(responses: Vec<Vec<u8>>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/pack", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                requests.push(read_request(&mut stream).await);
                // Size-limit tests intentionally close the connection before
                // an oversized server response has been completely written.
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            }
            requests
        });
        (url, server)
    }

    async fn read_frame(reader: &mut (impl AsyncBufRead + Unpin)) -> (String, Vec<u8>) {
        let mut header = String::new();
        assert_ne!(reader.read_line(&mut header).await.unwrap(), 0);
        let (length, url) = header.trim_end().split_once(' ').unwrap();
        let mut body = vec![0; length.parse().unwrap()];
        reader.read_exact(&mut body).await.unwrap();
        assert_eq!(reader.read_u8().await.unwrap(), b'\n');
        (url.to_owned(), body)
    }

    #[tokio::test]
    async fn reads_urls_until_blank_line_preserving_the_original_spelling() {
        let mut input =
            b"http://EXAMPLE.test/a%2Fb?x=1\r\nhttps://example.test/b\n\nignored\n".as_slice();
        assert_eq!(
            read_urls(&mut input).await.unwrap(),
            ["http://EXAMPLE.test/a%2Fb?x=1", "https://example.test/b"]
        );
    }

    #[tokio::test]
    async fn rejects_invalid_or_oversized_url_lines() {
        for line in [
            "file:///tmp/pack\n".to_owned(),
            "http://example.test/a b\n".to_owned(),
            "not-a-url\n".to_owned(),
            format!("http://example.test/{}\n", "x".repeat(MAX_URL_LINE_SIZE)),
        ] {
            assert!(read_urls(&mut line.as_bytes()).await.is_err());
        }
    }

    #[tokio::test]
    async fn polls_every_url_and_serializes_complete_binary_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let bodies = BTreeMap::from([
            (format!("{base}/first"), b"first\n\0".repeat(1024)),
            (format!("{base}/second"), b"\xff\nsecond".repeat(1024)),
        ]);

        // Neither response is sent until both requests arrive. Awaiting one
        // endless worker loop before starting the next would time out here.
        let server_bodies = bodies.clone();
        let server = tokio::spawn(async move {
            let mut pending = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                let path = request.split_whitespace().nth(1).unwrap();
                let bytes = response(&server_bodies[&format!("{base}{path}")], None);
                pending.push((stream, bytes));
            }
            for (mut stream, bytes) in pending {
                stream.write_all(&bytes).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        // The small duplex capacity forces partial writes while both updates
        // are ready, which exercises the single-writer framing boundary.
        let (mut output, input) = io::duplex(31);
        let urls = bodies.keys().cloned().collect();
        let worker =
            tokio::spawn(async move { run_sources(urls, test_client(), &mut output).await });
        let mut reader = io::BufReader::new(input);
        let received = timeout(Duration::from_secs(3), async {
            BTreeMap::from([read_frame(&mut reader).await, read_frame(&mut reader).await])
        })
        .await
        .expect("both configured resources must be fetched");

        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        server.await.unwrap();
        assert_eq!(received, bodies);
    }

    #[tokio::test]
    async fn a_stalled_resource_does_not_block_another_resources_update() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_url = format!("http://{}/slow", listener.local_addr().unwrap());
        let (started, slow_request) = tokio::sync::oneshot::channel();
        let stalled_server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        let (fast_url, fast_server) = serve_responses(vec![response(b"ready", None)]).await;

        let (mut output, input) = io::duplex(31);
        let urls = vec![slow_url, fast_url.clone()];
        let worker =
            tokio::spawn(async move { run_sources(urls, test_client(), &mut output).await });
        let mut reader = io::BufReader::new(input);
        timeout(Duration::from_secs(3), slow_request)
            .await
            .expect("the first resource must be requested")
            .unwrap();
        let received = timeout(Duration::from_secs(3), read_frame(&mut reader))
            .await
            .expect("the second resource must progress while the first is stalled");

        worker.abort();
        stalled_server.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        assert!(stalled_server.await.unwrap_err().is_cancelled());
        fast_server.await.unwrap();
        assert_eq!(received, (fast_url, b"ready".to_vec()));
    }

    #[tokio::test]
    async fn suppresses_duplicates_and_tracks_successful_etags() {
        let (url, server) = serve_responses(vec![
            response(b"first", Some("\"one\"")),
            b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_vec(),
            response(b"first", Some("\"two\"")),
            response(b"second", None),
        ])
        .await;
        let mut resource = Resource::new(url);
        let client = test_client();

        assert_eq!(
            resource.fetch(&client).await.unwrap(),
            Some(b"first".to_vec())
        );
        assert!(resource.fetch(&client).await.unwrap().is_none());
        assert!(resource.fetch(&client).await.unwrap().is_none());
        assert_eq!(
            resource.fetch(&client).await.unwrap(),
            Some(b"second".to_vec())
        );
        assert!(resource.etag.is_none());

        let requests = server.await.unwrap();
        assert!(!requests[0].to_ascii_lowercase().contains("if-none-match:"));
        for (request, etag) in requests[1..].iter().zip(["one", "one", "two"]) {
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains(&format!("if-none-match: \"{etag}\""))
            );
        }
    }

    #[tokio::test]
    async fn a_truncated_download_preserves_the_previous_cache_state() {
        let (url, server) = serve_responses(vec![
            response(b"old", Some("\"old\"")),
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nETag: \"incomplete\"\r\nConnection: close\r\n\r\nshort".to_vec(),
            response(b"new", Some("\"new\"")),
        ])
        .await;
        let mut resource = Resource::new(url);
        let client = test_client();

        assert_eq!(
            resource.fetch(&client).await.unwrap(),
            Some(b"old".to_vec())
        );
        let old_hash = resource.sha256;
        assert!(resource.fetch(&client).await.is_err());
        assert_eq!(resource.etag.as_ref().unwrap(), "\"old\"");
        assert_eq!(resource.sha256, old_hash);
        assert_eq!(
            resource.fetch(&client).await.unwrap(),
            Some(b"new".to_vec())
        );

        let requests = server.await.unwrap();
        assert!(
            requests[2]
                .to_ascii_lowercase()
                .contains("if-none-match: \"old\"")
        );
    }

    #[tokio::test]
    async fn rejects_an_oversized_content_length_without_committing_its_etag() {
        let (url, server) = serve_responses(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"oversized\"\r\nConnection: close\r\n\r\n",
            MAX_PACK_SIZE + 1
        ).into_bytes()])
        .await;
        let mut resource = Resource::new(url);
        assert!(
            resource
                .fetch(&test_client())
                .await
                .unwrap_err()
                .to_string()
                .contains("pack exceeds")
        );
        assert!(resource.etag.is_none());
        assert!(resource.sha256.is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn enforces_the_pack_size_boundary_on_chunked_responses() {
        for length in [MAX_PACK_SIZE, MAX_PACK_SIZE + 1] {
            let mut bytes = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: \"chunked\"\r\nConnection: close\r\n\r\n{length:x}\r\n"
            ).into_bytes();
            bytes.extend(std::iter::repeat_n(b'x', length));
            bytes.extend_from_slice(b"\r\n0\r\n\r\n");
            let (url, server) = serve_responses(vec![bytes]).await;
            let mut resource = Resource::new(url);
            let result = resource.fetch(&test_client()).await;

            if length == MAX_PACK_SIZE {
                assert_eq!(result.unwrap().unwrap().len(), MAX_PACK_SIZE);
            } else {
                assert!(result.unwrap_err().to_string().contains("pack exceeds"));
                assert!(resource.etag.is_none());
                assert!(resource.sha256.is_none());
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn rejects_a_not_modified_response_without_a_previous_body() {
        let (url, server) = serve_responses(vec![
            b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_vec(),
        ])
        .await;
        let mut resource = Resource::new(url);
        assert!(
            resource
                .fetch(&test_client())
                .await
                .unwrap_err()
                .to_string()
                .contains("before downloading")
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn reports_a_closed_output_pipe_instead_of_silently_losing_updates() {
        let (url, server) = serve_responses(vec![response(b"pack", None)]).await;
        let (mut output, input) = io::duplex(1);
        drop(input);
        assert!(
            run_sources(vec![url], test_client(), &mut output)
                .await
                .is_err()
        );
        server.await.unwrap();
    }
}
