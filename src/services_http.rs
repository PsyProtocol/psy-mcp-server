use anyhow::Context;
use std::{sync::OnceLock, time::Duration};

/// Longest wait for a connection to an endpoint to open.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest one exchange may take, from connecting to the last body byte.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Largest response body accepted from a service endpoint. A page of notes or
/// activity carries proofs, so the limit is generous; it exists so that an
/// endpoint cannot feed the server an endless body.
pub(crate) const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// An HTTP client for outbound calls: it never follows a redirect, gives up
/// on a connection that does not open within `connect_timeout`, and gives up
/// on an exchange that is not complete within `request_timeout`.
pub(crate) fn build_client(connect_timeout: Duration, request_timeout: Duration) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .build()
}

/// The shared client, built with `CONNECT_TIMEOUT` and `REQUEST_TIMEOUT`.
pub(crate) fn client() -> anyhow::Result<&'static reqwest::Client> {
    static CLIENT: OnceLock<Result<reqwest::Client, reqwest::Error>> = OnceLock::new();
    CLIENT
        .get_or_init(|| build_client(CONNECT_TIMEOUT, REQUEST_TIMEOUT))
        .as_ref()
        .map_err(|error| anyhow::anyhow!("could not build endpoint HTTP client: {error}"))
}

/// Read a response body, refusing one longer than `max_bytes`. The body is
/// counted after decompression, as it is received.
pub(crate) async fn read_body_capped(mut response: reqwest::Response, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    // A declared length over the limit is refused before reading anything.
    if let Some(declared) = response.content_length() {
        anyhow::ensure!(
            declared <= max_bytes as u64,
            "response body of {declared} bytes exceeds the {max_bytes}-byte limit"
        );
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.context("reading the response body failed")? {
        anyhow::ensure!(
            body.len() + chunk.len() <= max_bytes,
            "response body exceeds the {max_bytes}-byte limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Read at most `max_bytes` of a response body as text and stop there. Unlike
/// `read_body_capped` this never fails: a body that is too long or breaks off
/// yields what arrived. For answers that are shown, not parsed as a whole,
/// and that the caller may already have paid for.
pub(crate) async fn read_text_prefix(mut response: reqwest::Response, max_bytes: usize) -> String {
    let mut body = Vec::new();
    while body.len() < max_bytes {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk[..chunk.len().min(max_bytes - body.len())]),
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// `read_body_capped`, decoded as JSON.
pub(crate) async fn read_json_capped(response: reqwest::Response, max_bytes: usize) -> anyhow::Result<serde_json::Value> {
    let body = read_body_capped(response, max_bytes).await?;
    serde_json::from_slice(&body).context("endpoint returned a non-JSON response")
}

pub(crate) async fn get_json(url: &str) -> anyhow::Result<serde_json::Value> {
    get_json_with(client()?, url, MAX_BODY_BYTES).await
}

async fn get_json_with(client: &reqwest::Client, url: &str, max_bytes: usize) -> anyhow::Result<serde_json::Value> {
    let response = client.get(url).send().await.context("HTTP request failed")?;
    anyhow::ensure!(
        !response.status().is_redirection(),
        "endpoint returned HTTP {}; configure the final service URL directly",
        response.status()
    );
    read_json_capped(response, max_bytes).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Accept one connection, read the request head, then write `response`.
    async fn serve_once(response: impl Into<Vec<u8>>) -> anyhow::Result<(String, tokio::task::JoinHandle<std::io::Result<()>>)> {
        let response = response.into();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let url = format!("http://{}/", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await?);
            }
            socket.write_all(&response).await?;
            socket.shutdown().await
        });
        Ok((url, server))
    }

    #[tokio::test]
    async fn reads_json_from_the_configured_endpoint() -> anyhow::Result<()> {
        let (url, server) = serve_once(&b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"[..]).await?;
        assert_eq!(get_json(&url).await?, serde_json::json!({"ok": true}));
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn requires_the_final_service_url() -> anyhow::Result<()> {
        let (url, server) = serve_once(&b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"[..]).await?;
        let error = get_json(&url).await.expect_err("redirect responses must be rejected");
        assert!(error.to_string().contains("configure the final service URL directly"));
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn a_text_prefix_stops_at_the_limit_and_keeps_what_it_read() -> anyhow::Result<()> {
        let body = "a".repeat(64 * 1024);
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        let (url, _server) = serve_once(format!("{head}{body}")).await?;
        let text = read_text_prefix(client()?.get(&url).send().await?, 1000).await;
        assert_eq!(text, "a".repeat(1000), "a long body is cut, not refused: the caller may already have paid for it");

        let (url, server) = serve_once(&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"[..]).await?;
        assert_eq!(read_text_prefix(client()?.get(&url).send().await?, 1000).await, "hello");
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn a_text_prefix_survives_a_body_that_breaks_off() -> anyhow::Result<()> {
        // Declares 100 bytes, sends 5, closes.
        let (url, _server) = serve_once(&b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhello"[..]).await?;
        assert_eq!(read_text_prefix(client()?.get(&url).send().await?, 1000).await, "hello");
        Ok(())
    }

    fn json_string_body(len: usize) -> Vec<u8> {
        format!("\"{}\"", "a".repeat(len - 2)).into_bytes()
    }

    #[tokio::test]
    async fn a_body_within_the_limit_is_returned() -> anyhow::Result<()> {
        let body = json_string_body(1024);
        let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        response.extend_from_slice(&body);
        let (url, server) = serve_once(response).await?;
        let value = get_json_with(client()?, &url, 1024).await?;
        assert_eq!(value.as_str().map(str::len), Some(1022));
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn a_declared_length_over_the_limit_is_refused() -> anyhow::Result<()> {
        let body = json_string_body(1025);
        let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        response.extend_from_slice(&body);
        let (url, _server) = serve_once(response).await?;
        let Err(error) = get_json_with(client()?, &url, 1024).await else {
            panic!("one byte over the limit must be refused");
        };
        assert!(format!("{error:#}").contains("1024-byte limit"), "{error:#}");
        Ok(())
    }

    #[tokio::test]
    async fn an_undeclared_length_over_the_limit_is_refused_while_reading() -> anyhow::Result<()> {
        // No Content-Length: the body ends when the connection closes.
        let mut response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        response.extend_from_slice(&json_string_body(256 * 1024));
        let (url, _server) = serve_once(response).await?;
        let Err(error) = get_json_with(client()?, &url, 1024).await else {
            panic!("an over-limit stream must be refused");
        };
        assert!(format!("{error:#}").contains("1024-byte limit"), "{error:#}");
        Ok(())
    }

    #[tokio::test]
    async fn a_silent_endpoint_times_out_within_the_configured_bound() -> anyhow::Result<()> {
        // Accepts, reads the request, and then says nothing for much longer
        // than the client's limit.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let url = format!("http://{}/", listener.local_addr()?);
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await?);
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
            socket.shutdown().await
        });
        let client = build_client(Duration::from_millis(200), Duration::from_millis(300))?;
        let started = std::time::Instant::now();
        let error = get_json_with(&client, &url, 1024).await.expect_err("a silent endpoint must not hold the call");
        assert!(started.elapsed() < Duration::from_secs(2), "returned after {:?}", started.elapsed());
        let timed_out = error.chain().any(|cause| cause.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout));
        assert!(timed_out, "{error:#}");
        Ok(())
    }

    #[tokio::test]
    async fn a_stalled_body_times_out_within_the_configured_bound() -> anyhow::Result<()> {
        // Sends the headers and part of the body, then stalls.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let url = format!("http://{}/", listener.local_addr()?);
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await?);
            }
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n\"abc").await?;
            tokio::time::sleep(Duration::from_secs(3)).await;
            socket.shutdown().await
        });
        let client = build_client(Duration::from_millis(200), Duration::from_millis(300))?;
        let started = std::time::Instant::now();
        let error = get_json_with(&client, &url, 1024).await.expect_err("a stalled body must not hold the call");
        assert!(started.elapsed() < Duration::from_secs(2), "returned after {:?}", started.elapsed());
        let timed_out = error.chain().any(|cause| cause.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout));
        assert!(timed_out, "{error:#}");
        Ok(())
    }
}
