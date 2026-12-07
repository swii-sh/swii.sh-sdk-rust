# swiish Rust SDK

Tokio/Quinn SDK for `swiish`. Your service dials **out** to a swiish gateway over QUIC and accepts public traffic as `SwiishStream`s, with no open inbound ports, no public IP and no proxy sidecar.

## Installation

```toml
[dependencies]
swiish-sdk = "1.0"
```

Or from GitHub:

```toml
[dependencies]
swiish-sdk = { git = "https://github.com/swii-sh/swii.sh-sdk-rust" }
```

## Quick start

```rust
use swiish_sdk::{Config, SwiishListener};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::builder()
        .gateway_addr("edge.swii.sh:5858")
        .network_id("my-network")
        .auth_token(std::env::var("SWIISH_AUTH_TOKEN")?) // shared or swt1. token
        .name("my-app")                                   // → https://my-app.swii.sh
        .build();

    let listener = SwiishListener::bind(config).await?;
    loop {
        let stream = listener.accept().await?;
        // Verified identity forwarded by the gateway (when OIDC is enabled)
        if let Some(email) = stream.client_claim("email") {
            println!("request from {email}");
        }
        let (send, recv) = stream.split();
        // ... speak HTTP (or any protocol) over send/recv (SwiishStream also implements AsyncRead + AsyncWrite)
    }
}
```

## Your own domain (automatic ACME certificate)

```rust
let config = Config::builder()
    .name("my-app")
    .tls_enabled(true)
    .tls_sni("app.example.com") // CNAME to the gateway; must be in allowed_domains
    .build();
```

## Require sign-in at the gateway (OIDC)

```rust
use swiish_sdk::OidcConfig;

let config = Config::builder()
    .name("my-app")
    .oidc(OidcConfig {
        issuer: "https://authpole.swii.sh/organizations/acme".into(),
        client_id: "my-app".into(),
        client_secret: String::new(),
        scopes: vec![],
        redirect_url: String::new(),
        idp: None,
    })
    .build();
```

## Configuration

The gateway TLS certificate is verified by default (against `webpki-roots` plus `ca_cert` if supplied). Asymmetric proofs are verified end-to-end against `ca_cert` (ECDSA P-256/P-384, RSA, Ed25519).

| Builder method | Env fallback | Description |
|---|---|---|
| `gateway_addr` | `SWIISH_GATEWAY` | Gateway QUIC address |
| `network_id` | `SWIISH_NETWORK_ID` | Overlay network / realm |
| `auth_token` | `SWIISH_AUTH_TOKEN` | Shared token or `swt1.` capability token |
| `scheme` | `SWIISH_SCHEME` | Portal scheme, default `http` |
| `name` | `SWIISH_PORTAL_NAME` | Portal name (`my-app` or FQDN) |
| `ca_cert` | `SWIISH_AUTH_CA` | CA bundle for gateway TLS and asymmetric stream proofs |
| `server_name` | `SWIISH_SERVER_NAME` | Override gateway TLS server name |
| `insecure_skip_verify` | `SWIISH_INSECURE_SKIP_VERIFY` | Skip gateway TLS verification (local dev only) |
| `tls_enabled` | `SWIISH_PORTAL_TLS_ENABLED` | Request an ACME certificate |
| `tls_sni` | `SWIISH_PORTAL_SNI` | Custom public hostname |
| `oidc` | – | `OidcConfig { issuer, client_id, ... }` |

Explicit builder values always take precedence over environment variables.
