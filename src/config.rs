#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Vec<String>,
    pub redirect_url: String,
    pub idp: Option<String>,
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &if self.client_secret.is_empty() { "" } else { "[REDACTED]" })
            .field("scopes", &self.scopes)
            .field("redirect_url", &self.redirect_url)
            .field("idp", &self.idp)
            .finish()
    }
}

#[derive(Clone)]
pub struct Config {
    pub gateway_addr: String,
    pub org: Option<String>,
    pub domain: Option<String>,
    pub network_id: String,
    pub scheme: String,
    pub name: String,
    pub auth_token: Option<String>,
    pub app_key: Option<String>,
    pub oidc_token: Option<String>,
    pub oidc_token_file: Option<String>,
    pub token_url: Option<String>,
    pub ca_cert: Option<String>,
    pub server_name: Option<String>,
    pub tls_enabled: bool,
    pub tls_sni: Option<String>,
    pub oidc: Option<OidcConfig>,
    pub insecure_skip_verify: bool,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("gateway_addr", &self.gateway_addr)
            .field("org", &self.org)
            .field("domain", &self.domain)
            .field("network_id", &self.network_id)
            .field("scheme", &self.scheme)
            .field("name", &self.name)
            .field("auth_token", &self.auth_token.as_ref().map(|_| "[REDACTED]"))
            .field("app_key", &self.app_key.as_ref().map(|_| "[REDACTED]"))
            .field("oidc_token", &self.oidc_token.as_ref().map(|_| "[REDACTED]"))
            .field("oidc_token_file", &self.oidc_token_file)
            .field("token_url", &self.token_url)
            .field("ca_cert", &self.ca_cert)
            .field("server_name", &self.server_name)
            .field("tls_enabled", &self.tls_enabled)
            .field("tls_sni", &self.tls_sni)
            .field("oidc", &self.oidc)
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .finish()
    }
}

pub struct ConfigBuilder {
    config: Config,
    scheme_set: bool,
    tls_enabled_set: bool,
    insecure_skip_verify_set: bool,
}

fn parse_env_bool(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_domain_sni(name: &str, domain: Option<&str>) -> Option<String> {
    let dom = domain?.trim().to_ascii_lowercase();
    let dom = dom.trim_start_matches('.');
    let pname = name.trim();
    if dom.is_empty() || pname.is_empty() {
        return None;
    }
    let suffix = format!(".{dom}");
    if pname.to_ascii_lowercase().ends_with(&suffix) {
        Some(pname.to_string())
    } else {
        Some(format!("{pname}.{dom}"))
    }
}

impl ConfigBuilder {
    pub fn new() -> Self {
        Self {
            config: Config {
                gateway_addr: "".to_string(),
                org: None,
                domain: None,
                network_id: "".to_string(),
                scheme: "http".to_string(),
                name: "".to_string(),
                auth_token: None,
                app_key: None,
                oidc_token: None,
                oidc_token_file: None,
                token_url: None,
                ca_cert: None,
                server_name: None,
                tls_enabled: false,
                tls_sni: None,
                oidc: None,
                insecure_skip_verify: false,
            },
            scheme_set: false,
            tls_enabled_set: false,
            insecure_skip_verify_set: false,
        }
    }

    pub fn gateway_addr(mut self, addr: impl Into<String>) -> Self {
        self.config.gateway_addr = addr.into();
        self
    }

    pub fn org(mut self, org: impl Into<String>) -> Self {
        self.config.org = Some(org.into());
        self
    }

    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        self.config.domain = Some(domain.into());
        self
    }

    pub fn network_id(mut self, id: impl Into<String>) -> Self {
        self.config.network_id = id.into();
        self
    }

    pub fn scheme(mut self, scheme: impl Into<String>) -> Self {
        self.config.scheme = scheme.into();
        self.scheme_set = true;
        self
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.config.name = name.into();
        self
    }

    pub fn auth_token(mut self, token: impl Into<String>) -> Self {
        self.config.auth_token = Some(token.into());
        self
    }

    pub fn app_key(mut self, key: impl Into<String>) -> Self {
        self.config.app_key = Some(key.into());
        self
    }

    pub fn oidc_token(mut self, token: impl Into<String>) -> Self {
        self.config.oidc_token = Some(token.into());
        self
    }

    pub fn oidc_token_file(mut self, path: impl Into<String>) -> Self {
        self.config.oidc_token_file = Some(path.into());
        self
    }

    pub fn token_url(mut self, url: impl Into<String>) -> Self {
        self.config.token_url = Some(url.into());
        self
    }

    pub fn ca_cert(mut self, path: impl Into<String>) -> Self {
        self.config.ca_cert = Some(path.into());
        self
    }

    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.config.server_name = Some(name.into());
        self
    }

    pub fn tls_enabled(mut self, enabled: bool) -> Self {
        self.config.tls_enabled = enabled;
        self.tls_enabled_set = true;
        self
    }

    pub fn tls_sni(mut self, sni: impl Into<String>) -> Self {
        self.config.tls_sni = Some(sni.into());
        self
    }

    pub fn oidc(mut self, oidc: OidcConfig) -> Self {
        self.config.oidc = Some(oidc);
        self
    }

    pub fn insecure_skip_verify(mut self, skip: bool) -> Self {
        self.config.insecure_skip_verify = skip;
        self.insecure_skip_verify_set = true;
        self
    }

    pub fn build(mut self) -> Config {
        if self.config.gateway_addr.is_empty() {
            if let Some(v) = non_empty_env("SWIISH_GATEWAY") {
                self.config.gateway_addr = v;
            }
        }
        if self.config.org.is_none() {
            self.config.org = non_empty_env("SWIISH_ORG");
        }
        if self.config.domain.is_none() {
            self.config.domain = non_empty_env("SWIISH_DOMAIN");
        }
        if self.config.network_id.is_empty() {
            if let Some(v) = non_empty_env("SWIISH_NETWORK_ID") {
                self.config.network_id = v;
            } else if let Some(ref org) = self.config.org {
                let trimmed = org.trim();
                if !trimmed.is_empty() {
                    self.config.network_id = trimmed.to_string();
                }
            }
        }
        if !self.scheme_set {
            if let Some(v) = non_empty_env("SWIISH_SCHEME") {
                self.config.scheme = v;
            }
        }
        if self.config.name.is_empty() {
            if let Some(v) = non_empty_env("SWIISH_PORTAL_NAME") {
                self.config.name = v;
            }
        }
        if self.config.auth_token.is_none() {
            self.config.auth_token = non_empty_env("SWIISH_AUTH_TOKEN");
        }
        if self.config.app_key.is_none() {
            self.config.app_key = non_empty_env("SWIISH_APP_KEY");
        }
        if self.config.app_key.is_none() {
            if let Some(ref tok) = self.config.auth_token {
                if tok.trim().starts_with("swk1.") {
                    self.config.app_key = Some(tok.trim().to_string());
                    self.config.auth_token = None;
                }
            }
        }
        if self.config.oidc_token.is_none() {
            self.config.oidc_token = non_empty_env("SWIISH_OIDC_TOKEN");
        }
        if self.config.oidc_token_file.is_none() {
            self.config.oidc_token_file = non_empty_env("SWIISH_OIDC_TOKEN_FILE");
        }
        if self.config.token_url.is_none() {
            self.config.token_url = non_empty_env("SWIISH_TOKEN_URL");
        }
        if self.config.ca_cert.is_none() {
            self.config.ca_cert = non_empty_env("SWIISH_AUTH_CA");
        }
        if self.config.server_name.is_none() {
            self.config.server_name = non_empty_env("SWIISH_SERVER_NAME");
        }
        if !self.tls_enabled_set {
            if let Some(v) = non_empty_env("SWIISH_PORTAL_TLS_ENABLED") {
                self.config.tls_enabled = parse_env_bool(&v);
            }
        }
        if self.config.tls_sni.is_none() {
            self.config.tls_sni = non_empty_env("SWIISH_PORTAL_SNI")
                .or_else(|| resolve_domain_sni(&self.config.name, self.config.domain.as_deref()));
        }
        if !self.insecure_skip_verify_set {
            if let Some(v) = non_empty_env("SWIISH_INSECURE_SKIP_VERIFY") {
                self.config.insecure_skip_verify = parse_env_bool(&v);
            }
        }
        self.config
    }
}

impl Config {
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::new()
    }
}
