// Environment-variable fallback tests live in their own integration test binary so
// mutating process env cannot race with the gateway e2e tests in test_sdk.rs.
use std::env;
use swiish_sdk::Config;

#[test]
fn test_config_env_fallbacks_and_precedence() {
    env::set_var("SWIISH_GATEWAY", "gw.example.com:5858");
    env::set_var("SWIISH_NETWORK_ID", "env-net");
    env::set_var("SWIISH_PORTAL_NAME", "env-app");
    env::set_var("SWIISH_SCHEME", "tls");
    env::set_var("SWIISH_AUTH_TOKEN", "swt1.env");
    env::set_var("SWIISH_PORTAL_TLS_ENABLED", "true");
    env::set_var("SWIISH_PORTAL_SNI", "app.example.com");

    let cfg = Config::builder().build();
    assert_eq!(cfg.gateway_addr, "gw.example.com:5858");
    assert_eq!(cfg.network_id, "env-net");
    assert_eq!(cfg.name, "env-app");
    assert_eq!(cfg.scheme, "tls");
    assert_eq!(cfg.auth_token.as_deref(), Some("swt1.env"));
    assert!(cfg.tls_enabled);
    assert_eq!(cfg.tls_sni.as_deref(), Some("app.example.com"));

    let explicit = Config::builder()
        .gateway_addr("other:1")
        .name("explicit")
        .scheme("http")
        .tls_enabled(false)
        .build();
    assert_eq!(explicit.gateway_addr, "other:1");
    assert_eq!(explicit.name, "explicit");
    assert_eq!(explicit.scheme, "http");
    assert!(!explicit.tls_enabled);
    // Unset fields still fall back to env.
    assert_eq!(explicit.network_id, "env-net");

    for k in [
        "SWIISH_GATEWAY",
        "SWIISH_NETWORK_ID",
        "SWIISH_ORG",
        "SWIISH_DOMAIN",
        "SWIISH_PORTAL_NAME",
        "SWIISH_SCHEME",
        "SWIISH_AUTH_TOKEN",
        "SWIISH_PORTAL_TLS_ENABLED",
        "SWIISH_PORTAL_SNI",
    ] {
        env::remove_var(k);
    }

    // Multitenant org + domain derivation without SWIISH_NETWORK_ID or SWIISH_PORTAL_SNI.
    env::set_var("SWIISH_ORG", "acme");
    env::set_var("SWIISH_DOMAIN", "acme.com");
    env::set_var("SWIISH_PORTAL_NAME", "api");

    let mt = Config::builder().build();
    assert_eq!(mt.org.as_deref(), Some("acme"));
    assert_eq!(mt.network_id, "acme");
    assert_eq!(mt.domain.as_deref(), Some("acme.com"));
    assert_eq!(mt.tls_sni.as_deref(), Some("api.acme.com"));

    let already_qualified = Config::builder()
        .org("acme")
        .domain(".ACME.com")
        .name("api.acme.com")
        .build();
    assert_eq!(already_qualified.tls_sni.as_deref(), Some("api.acme.com"));

    for k in ["SWIISH_ORG", "SWIISH_DOMAIN", "SWIISH_PORTAL_NAME"] {
        env::remove_var(k);
    }
}

