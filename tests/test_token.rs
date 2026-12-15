use std::io::{Read, Write};
use std::net::TcpListener;
use swiish_sdk::{resolve_session_token, resolve_token_url, Config};

#[test]
fn test_resolve_token_url_defaults() {
    assert_eq!(
        resolve_token_url(None, "edge.swii.sh:5858"),
        "https://console.swii.sh/auth/token"
    );
    assert_eq!(
        resolve_token_url(Some("https://custom.local/token"), "edge.swii.sh:5858"),
        "https://custom.local/token"
    );
}

#[tokio::test]
async fn test_resolve_session_token_app_key_and_oidc_file() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("\"grant_type\":\"app_key\"") {
                r#"{"access_token":"swt1.from-app-key","token_type":"Bearer","expires_in":3600}"#
            } else if req.contains("\"subject_token\":\"jwt.rust.sig\"") {
                r#"{"access_token":"swt1.from-oidc","token_type":"Bearer","expires_in":3600}"#
            } else {
                r#"{"error":"invalid_request"}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let token_url = format!("http://{addr}/auth/token");

    // 1. swk1. AppKey passed via auth_token is promoted and exchanged.
    let cfg_app = Config::builder()
        .gateway_addr("edge.swii.sh:5858")
        .org("acme")
        .auth_token("swk1.rust-test")
        .token_url(&token_url)
        .build();
    let tok1 = resolve_session_token(&cfg_app).await.unwrap();
    assert_eq!(tok1.as_deref(), Some("swt1.from-app-key"));

    // 2. OIDC workload token read from file and exchanged.
    let path = std::env::temp_dir().join(format!("swiish-rust-jwt-{}.tok", std::process::id()));
    std::fs::write(&path, "jwt.rust.sig\n").unwrap();
    let cfg_oidc = Config::builder()
        .gateway_addr("edge.swii.sh:5858")
        .org("acme")
        .oidc_token_file(path.to_string_lossy().to_string())
        .token_url(&token_url)
        .build();
    let tok2 = resolve_session_token(&cfg_oidc).await.unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(tok2.as_deref(), Some("swt1.from-oidc"));

    server.join().unwrap();
}
