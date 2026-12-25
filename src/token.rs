use crate::config::Config;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::RootCertStore;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_TOKEN_EXCHANGE_URL: &str = "https://console.swii.sh/auth/token";

pub fn resolve_token_url(token_url: Option<&str>, gateway_addr: &str) -> String {
    if let Some(u) = token_url {
        let t = u.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(v) = std::env::var("SWIISH_TOKEN_URL") {
        let t = v.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(v) = std::env::var("SWIISH_CONSOLE_URL") {
        let t = v.trim().trim_end_matches('/');
        if !t.is_empty() {
            return format!("{t}/auth/token");
        }
    }
    let gw = gateway_addr.trim();
    if !gw.is_empty() {
        let host = if gw.starts_with('[') {
            gw.find(']').map(|i| &gw[1..i]).unwrap_or(gw)
        } else if let Some(idx) = gw.rfind(':') {
            &gw[..idx]
        } else {
            gw
        };
        if host.len() > 5 && host[..5].eq_ignore_ascii_case("edge.") {
            return format!("https://console.{}/auth/token", &host[5..]);
        }
        if !host.is_empty() {
            return format!("https://{host}/auth/token");
        }
    }
    DEFAULT_TOKEN_EXCHANGE_URL.to_string()
}

pub async fn resolve_session_token(
    config: &Config,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
    let mut app_key = config
        .app_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut static_tok = config
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if app_key.is_none() {
        if let Some(ref tok) = static_tok {
            if tok.starts_with("swk1.") {
                app_key = Some(tok.clone());
                static_tok = None;
            }
        }
    }

    let oidc_jwt = if app_key.is_none() {
        if let Some(ref path) = config.oidc_token_file {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                let raw = fs::read_to_string(trimmed)?;
                let jwt = raw.trim().to_string();
                if jwt.is_empty() {
                    return Err(format!("oidc_token_file {trimmed:?} is empty").into());
                }
                Some(jwt)
            } else {
                None
            }
        } else {
            config
                .oidc_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        }
    } else {
        None
    };

    if app_key.is_none() && oidc_jwt.is_none() {
        return Ok(static_tok);
    }

    let token_url = resolve_token_url(config.token_url.as_deref(), &config.gateway_addr);
    let org = config.org.clone().unwrap_or_default();
    let network_id = config.network_id.clone();
    let ca_cert = config.ca_cert.clone();
    let insecure = config.insecure_skip_verify;

    let body = build_exchange_json(
        app_key.as_deref(),
        oidc_jwt.as_deref(),
        org.trim(),
        network_id.trim(),
    );

    let access_token = tokio::task::spawn_blocking(move || {
        post_token_exchange(&token_url, &body, ca_cert.as_deref(), insecure)
    })
    .await??;

    Ok(Some(access_token))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn build_exchange_json(
    app_key: Option<&str>,
    oidc_jwt: Option<&str>,
    org: &str,
    network_id: &str,
) -> String {
    let mut fields: Vec<String> = Vec::new();
    if let Some(k) = app_key {
        fields.push(format!("\"grant_type\":{}", json_escape("app_key")));
        fields.push(format!("\"app_key\":{}", json_escape(k)));
    } else if let Some(jwt) = oidc_jwt {
        fields.push(format!(
            "\"grant_type\":{}",
            json_escape("urn:ietf:params:oauth:grant-type:token-exchange")
        ));
        fields.push(format!("\"subject_token\":{}", json_escape(jwt)));
    }
    if !org.is_empty() {
        fields.push(format!("\"org\":{}", json_escape(org)));
    }
    if !network_id.is_empty() {
        fields.push(format!("\"network_id\":{}", json_escape(network_id)));
    }
    format!("{{{}}}", fields.join(","))
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "::1"
}

fn parse_url(raw: &str) -> Result<(bool, String, u16, String), Box<dyn std::error::Error + Send + Sync>> {
    if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
        return Err("token_url contains invalid control characters".into());
    }
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported token_url scheme: {raw}").into());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        return Err("token_url must not contain userinfo".into());
    }
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']').ok_or("invalid IPv6 host in token_url")?;
        let host = stripped[..end].to_string();
        let tail = &stripped[end + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()?
        } else {
            default_port
        };
        (host, port)
    } else if let Some(idx) = authority.rfind(':') {
        (authority[..idx].to_string(), authority[idx + 1..].parse::<u16>()?)
    } else {
        (authority.to_string(), default_port)
    };
    if !is_https && !is_loopback_host(&host) {
        return Err(format!("insecure http token_url is not allowed: {raw}").into());
    }
    Ok((is_https, host, port, path))
}

const MAX_TOKEN_RESPONSE_BYTES: u64 = 64 * 1024;

fn post_token_exchange(
    raw_url: &str,
    body: &str,
    ca_cert: Option<&str>,
    insecure_skip_verify: bool,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let (is_https, host, port, path) = parse_url(raw_url)?;
    let addr = format!("{host}:{port}");
    let stream = TcpStream::connect(&addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;

    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );

    let mut raw_resp = Vec::new();
    if is_https {
        let mut root_store = RootCertStore::empty();
        if let Some(ca_path) = ca_cert {
            let cert_data = fs::read(ca_path)?;
            let certs = rustls_pemfile::certs(&mut &cert_data[..])
                .collect::<Result<Vec<_>, _>>()?;
            for cert in certs {
                root_store.add(cert)?;
            }
        } else {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let mut tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        if insecure_skip_verify {
            #[derive(Debug)]
            struct NoVerify;
            impl rustls::client::danger::ServerCertVerifier for NoVerify {
                fn verify_server_cert(
                    &self,
                    _: &CertificateDer<'_>,
                    _: &[CertificateDer<'_>],
                    _: &ServerName<'_>,
                    _: &[u8],
                    _: rustls::pki_types::UnixTime,
                ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                    Ok(rustls::client::danger::ServerCertVerified::assertion())
                }
                fn verify_tls12_signature(
                    &self,
                    _: &[u8],
                    _: &CertificateDer<'_>,
                    _: &rustls::DigitallySignedStruct,
                ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                    Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
                }
                fn verify_tls13_signature(
                    &self,
                    _: &[u8],
                    _: &CertificateDer<'_>,
                    _: &rustls::DigitallySignedStruct,
                ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                    Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
                }
                fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                    vec![
                        rustls::SignatureScheme::RSA_PKCS1_SHA256,
                        rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                        rustls::SignatureScheme::RSA_PSS_SHA256,
                        rustls::SignatureScheme::ED25519,
                    ]
                }
            }
            tls_cfg.dangerous().set_certificate_verifier(Arc::new(NoVerify));
        }
        let server_name = ServerName::try_from(host)?;
        let conn = rustls::ClientConnection::new(Arc::new(tls_cfg), server_name)?;
        let mut tls_stream = rustls::StreamOwned::new(conn, stream);
        tls_stream.write_all(req.as_bytes())?;
        tls_stream.flush()?;
        match tls_stream.take(MAX_TOKEN_RESPONSE_BYTES + 1).read_to_end(&mut raw_resp) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(e.into()),
        }
    } else {
        let mut s = stream;
        s.write_all(req.as_bytes())?;
        s.flush()?;
        s.take(MAX_TOKEN_RESPONSE_BYTES + 1).read_to_end(&mut raw_resp)?;
    }
    if (raw_resp.len() as u64) > MAX_TOKEN_RESPONSE_BYTES {
        return Err("token exchange response exceeded maximum allowed size".into());
    }

    let resp_str = String::from_utf8(raw_resp)?;
    let (head, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response from token exchange endpoint")?;
    let status_line = head.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status_code < 200 || status_code >= 300 {
        return Err(format!(
            "swiish token exchange at {raw_url} returned HTTP {status_code}: {}",
            resp_body.trim()
        )
        .into());
    }
    let decoded_body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked(resp_body)?
    } else {
        resp_body.to_string()
    };

    extract_json_string(&decoded_body, "access_token")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "token exchange response missing access_token".into())
}

fn decode_chunked(mut s: &str) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let mut out = String::new();
    loop {
        let Some((len_line, rest)) = s.split_once("\r\n") else {
            break;
        };
        let len_hex = len_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(len_hex, 16)?;
        if len == 0 {
            break;
        }
        if rest.len() < len {
            return Err("truncated chunked HTTP response".into());
        }
        out.push_str(&rest[..len]);
        s = rest[len..].strip_prefix("\r\n").unwrap_or(&rest[len..]);
    }
    Ok(out)
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let mut chars = rest.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut val = String::new();
    let mut escaped = false;
    for ch in chars {
        if escaped {
            match ch {
                '"' => val.push('"'),
                '\\' => val.push('\\'),
                '/' => val.push('/'),
                'n' => val.push('\n'),
                'r' => val.push('\r'),
                't' => val.push('\t'),
                other => val.push(other),
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(val);
        } else {
            val.push(ch);
        }
    }
    None
}
