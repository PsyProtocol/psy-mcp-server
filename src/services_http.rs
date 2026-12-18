use anyhow::Context;
use std::sync::OnceLock;

pub(crate) fn client() -> anyhow::Result<&'static reqwest::Client> {
    static CLIENT: OnceLock<Result<reqwest::Client, reqwest::Error>> = OnceLock::new();
    CLIENT
        .get_or_init(|| reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build())
        .as_ref()
        .map_err(|error| anyhow::anyhow!("could not build endpoint HTTP client: {error}"))
}

pub(crate) async fn get_json(url: &str) -> anyhow::Result<serde_json::Value> {
    let response = client()?.get(url).send().await.context("HTTP request failed")?;
    anyhow::ensure!(
        !response.status().is_redirection(),
        "endpoint returned HTTP {}; configure the final service URL directly",
        response.status()
    );
    response.json().await.context("endpoint returned a non-JSON response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn serve_once(response: &'static [u8]) -> anyhow::Result<(String, tokio::task::JoinHandle<std::io::Result<()>>)> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let url = format!("http://{}/", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await?);
            }
            socket.write_all(response).await?;
            socket.shutdown().await
        });
        Ok((url, server))
    }

    #[tokio::test]
    async fn reads_json_from_the_configured_endpoint() -> anyhow::Result<()> {
        let (url, server) = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}").await?;
        assert_eq!(get_json(&url).await?, serde_json::json!({"ok": true}));
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn requires_the_final_service_url() -> anyhow::Result<()> {
        let (url, server) = serve_once(b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
        let error = get_json(&url).await.expect_err("redirect responses must be rejected");
        assert!(error.to_string().contains("configure the final service URL directly"));
        server.await??;
        Ok(())
    }
}
