# swiish Rust SDK

[![crates.io](https://img.shields.io/crates/v/swiish-sdk?style=flat-square&labelColor=0b0e14)](https://crates.io/crates/swiish-sdk)
[![Website](https://img.shields.io/badge/website-swii.sh-38bdf8?style=flat-square&labelColor=0b0e14)](https://swii.sh/sdk/rust/)
[![Docs](https://img.shields.io/badge/docs-swii.sh%2Fdocs-34d399?style=flat-square&labelColor=0b0e14)](https://swii.sh/docs/)

Tokio/Quinn SDK for [swii.sh](https://swii.sh) (`swiish`). Your service dials **out** to a swiish gateway over QUIC and accepts public traffic as `SwiishStream`s, with no open inbound ports, no public IP and no proxy sidecar. See the [Rust SDK guide](https://swii.sh/sdk/rust/), [full documentation](https://swii.sh/docs/), and [tunnel comparisons](https://swii.sh/compare/).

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
        .org("acme")                                      // → https://my-app.acme.swii.sh
        .auth_token(std::env::var("SWIISH_AUTH_TOKEN")?)  // org-bound swt1. token
        .name("my-app")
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

## Multitenant Organizations & Custom Domains

Every organization runs in an isolated runtime with encrypted DNS TXT state (`_swiish.<org>.swii.sh`) and org-namespaced TLS certificates:

- **Platform portals**: `https://<name>.<org>.swii.sh` via `.org(...)` / `SWIISH_ORG`
- **Custom-domain portals**: `https://<name>.<domain>` (without the org slug) — verify ownership with `_swiish.<domain>` TXT and choose any of 5 TLS modes (`managed_acme`, `custom_acme`, `byoc`, `ssm`, or zero-knowledge `passthrough`):

```rust
let config = Config::builder()
    .org("acme")
    .domain("acme.com") // derives SNI "my-app.acme.com" (no org slug)
    .name("my-app")
    .tls_enabled(true)
    .build();
```

## Require sign-in at the gateway (OIDC)

```rust
use swiish_sdk::OidcConfig;

let config = Config::builder()
    .org("acme")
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
| `org` | `SWIISH_ORG` | Organization slug (e.g. `acme` for `<name>.acme.swii.sh`; fallback for `network_id`) |
| `domain` | `SWIISH_DOMAIN` | Verified org custom domain (derives `<name>.<domain>` SNI without org slug) |
| `network_id` | `SWIISH_NETWORK_ID` | Overlay network / realm (defaults to `org` when unset) |
| `auth_token` | `SWIISH_AUTH_TOKEN` | Shared token or org-bound `swt1.` capability token |
| `scheme` | `SWIISH_SCHEME` | Portal scheme, default `http` |
| `name` | `SWIISH_PORTAL_NAME` | Portal name (`my-app` or FQDN) |
| `ca_cert` | `SWIISH_AUTH_CA` | CA bundle for gateway TLS and asymmetric stream proofs |
| `server_name` | `SWIISH_SERVER_NAME` | Override gateway TLS server name |
| `insecure_skip_verify` | `SWIISH_INSECURE_SKIP_VERIFY` | Skip gateway TLS verification (local dev only) |
| `tls_enabled` | `SWIISH_PORTAL_TLS_ENABLED` | Request an ACME certificate |
| `tls_sni` | `SWIISH_PORTAL_SNI` | Explicit custom public hostname (overrides `domain`) |
| `oidc` | – | `OidcConfig { issuer, client_id, ... }` |

Explicit builder values always take precedence over environment variables.
