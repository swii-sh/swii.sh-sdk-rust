#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Vec<String>,
    pub redirect_url: String,
    pub idp: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub gateway_addr: String,
    pub network_id: String,
    pub scheme: String,
    pub name: String,
    pub auth_token: Option<String>,
    pub ca_cert: Option<String>,
    pub server_name: Option<String>,
    pub tls_enabled: bool,
    pub tls_sni: Option<String>,
    pub oidc: Option<OidcConfig>,
    pub insecure_skip_verify: bool,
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

impl ConfigBuilder {
    pub fn new() -> Self {
        Self {
            config: Config {
                gateway_addr: "".to_string(),
                network_id: "".to_string(),
                scheme: "http".to_string(),
                name: "".to_string(),
                auth_token: None,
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
        if self.config.network_id.is_empty() {
            if let Some(v) = non_empty_env("SWIISH_NETWORK_ID") {
                self.config.network_id = v;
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
            self.config.tls_sni = non_empty_env("SWIISH_PORTAL_SNI");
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
