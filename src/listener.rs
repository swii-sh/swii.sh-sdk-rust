use crate::config::Config;
use crate::framing::read_exactly;
use crate::proto::edge::{Hello, Message as EdgeMessage, Sub};
use crate::proto::connect::StreamAuthorizationProof;
use crate::stream::SwiishStream;
use prost::Message;
use quinn::{ClientConfig, Connection};
use std::fs;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::RootCertStore;

pub struct SwiishListener {
    config: Config,
    active_token: Option<String>,
    ca_certs: Option<std::sync::Arc<Vec<x509_cert::Certificate>>>,
    connection: Connection,
}

impl SwiishListener {
    pub async fn bind(config: Config) -> Result<Self, Box<dyn std::error::Error>> {
        let active_token = crate::token::resolve_session_token(&config)
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e })?;

        let parts: Vec<&str> = config.gateway_addr.split(':').collect();
        if parts.len() != 2 {
            return Err("Invalid gateway address format, expected host:port".into());
        }
        let host = parts[0];
        let port: u16 = parts[1].parse()?;

        // Resolve host
        let addr = std::net::ToSocketAddrs::to_socket_addrs(&format!("{}:{}", host, port))?
            .next()
            .ok_or("Could not resolve gateway address")?;

        let mut root_store = RootCertStore::empty();
        let ca_certs = if let Some(ca_path) = &config.ca_cert {
            let cert_data = fs::read(ca_path)?;
            let certs = rustls_pemfile::certs(&mut &cert_data[..])
                .collect::<Result<Vec<_>, _>>()?;
            for cert in certs {
                root_store.add(cert)?;
            }
            Some(std::sync::Arc::new(crate::proof::load_ca_certs(ca_path)))
        } else {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            None
        };

        let mut client_crypto = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();

        // ALPN configuration
        client_crypto.alpn_protocols = vec![
            b"amp".to_vec(),
            b"swiish".to_vec(),
            b"quic".to_vec(),
        ];

        // Only disable certificate verification when explicitly requested.
        if config.insecure_skip_verify {
            #[derive(Debug)]
            struct SkipServerVerification;
            impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
                fn verify_server_cert(
                    &self,
                    _end_entity: &CertificateDer<'_>,
                    _intermediates: &[CertificateDer<'_>],
                    _server_name: &ServerName<'_>,
                    _ocsp_response: &[u8],
                    _now: rustls::pki_types::UnixTime,
                ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                    Ok(rustls::client::danger::ServerCertVerified::assertion())
                }
                fn verify_tls12_signature(
                    &self,
                    _message: &[u8],
                    _cert: &CertificateDer<'_>,
                    _dss: &rustls::DigitallySignedStruct,
                ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                    Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
                }
                fn verify_tls13_signature(
                    &self,
                    _message: &[u8],
                    _cert: &CertificateDer<'_>,
                    _dss: &rustls::DigitallySignedStruct,
                ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                    Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
                }
                fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                    vec![
                        rustls::SignatureScheme::RSA_PKCS1_SHA1,
                        rustls::SignatureScheme::ECDSA_SHA1_Legacy,
                        rustls::SignatureScheme::RSA_PKCS1_SHA256,
                        rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                        rustls::SignatureScheme::RSA_PKCS1_SHA384,
                        rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                        rustls::SignatureScheme::RSA_PKCS1_SHA512,
                        rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
                        rustls::SignatureScheme::RSA_PSS_SHA256,
                        rustls::SignatureScheme::RSA_PSS_SHA384,
                        rustls::SignatureScheme::RSA_PSS_SHA512,
                        rustls::SignatureScheme::ED25519,
                        rustls::SignatureScheme::ED448,
                    ]
                }
            }
            client_crypto
                .dangerous()
                .set_certificate_verifier(std::sync::Arc::new(SkipServerVerification));
        }

        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(100u32.into());
        let mut client_config = ClientConfig::new(std::sync::Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto)?));
        client_config.transport_config(std::sync::Arc::new(transport));

        let mut endpoint = quinn::Endpoint::client("[::]:0".parse().unwrap())?;
        endpoint.set_default_client_config(client_config);

        let server_name = config.server_name.clone().unwrap_or_else(|| host.to_string());
        
        let connection = endpoint.connect(addr, &server_name)?.await?;

        // Open a bidirectional stream for control flow
        let (mut send_stream, mut recv_stream) = connection.open_bi().await?;

        // Write Hello message
        let hello = Hello {
            network_id: config.network_id.clone(),
            auth: active_token.as_ref().map(|t| crate::proto::edge::hello::Auth::Token(crate::proto::edge::Token {
                value: t.clone(),
            })),
        };
        let hello_msg = EdgeMessage {
            action: Some(crate::proto::edge::message::Action::Hello(hello)),
        };

        crate::framing::write_frame(&mut send_stream, &hello_msg).await.map_err(|e| e as Box<dyn std::error::Error>)?;

        // Write Sub message
        let mut meta = std::collections::HashMap::new();
        let oidc = config.oidc.as_ref().map(|o| {
            if let Some(idp) = &o.idp {
                meta.insert("oidc.idp".to_string(), idp.clone());
            }
            crate::proto::edge::OidcConfig {
                issuer: o.issuer.clone(),
                client_id: o.client_id.clone(),
                client_secret: o.client_secret.clone(),
                scopes: o.scopes.clone(),
                redirect_url: o.redirect_url.clone(),
            }
        });
        let tls = if config.tls_enabled || config.tls_sni.is_some() {
            Some(crate::proto::edge::TlsConfig {
                enabled: config.tls_enabled,
                sni: config.tls_sni.clone().unwrap_or_default(),
            })
        } else {
            None
        };

        let sub = Sub {
            scheme: config.scheme.clone(),
            name: config.name.clone(),
            addr: String::new(), // Empty address triggers direct stream mode
            meta,
            oidc,
            tls,
        };
        let sub_msg = EdgeMessage {
            action: Some(crate::proto::edge::message::Action::Sub(sub)),
        };

        crate::framing::write_frame(&mut send_stream, &sub_msg).await.map_err(|e| e as Box<dyn std::error::Error>)?;

        // Keep the control stream alive (read loop in background)
        tokio::spawn(async move {
            let _send = send_stream; // keep send stream alive
            let mut buf = [0u8; 1024];
            loop {
                match recv_stream.read(&mut buf).await {
                    Ok(Some(_)) => {} 
                    Ok(None) => break,
                    Err(_) => break, 
                }
            }
        });

        Ok(Self { config, active_token, ca_certs, connection })
    }

    pub async fn accept(&self) -> Result<SwiishStream, Box<dyn std::error::Error + Send + Sync>> {
        const MAX_PROOF_LEN: usize = 65536;
        let expected_portal = if !self.config.scheme.is_empty() && !self.config.name.is_empty() {
            format!("{}://{}", self.config.scheme, self.config.name)
        } else {
            String::new()
        };
        let expected_sni = self
            .config
            .tls_sni
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|sni| format!("{}://{}", self.config.scheme, sni));

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        loop {
            tokio::select! {
                Some(stream) = rx.recv() => {
                    return Ok(stream);
                }
                res = self.connection.accept_bi() => {
                    let (send, mut recv) = res?;
                    let ca_certs = self.ca_certs.clone();
                    let active_token = self.active_token.clone();
                    let exp_portal = expected_portal.clone();
                    let exp_sni = expected_sni.clone();
                    let tx = tx.clone();

                    tokio::spawn(async move {
                        let res = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                            let len_bytes = read_exactly(&mut recv, 4).await.ok()?;
                            let len = u32::from_be_bytes(len_bytes.clone().try_into().ok()?) as usize;
                            if len == 0 || len > MAX_PROOF_LEN {
                                return None;
                            }
                            if len_bytes[0] != 0x00 {
                                // Fail closed: unsigned legacy streams are rejected.
                                return None;
                            }
                            let payload = read_exactly(&mut recv, len).await.ok()?;
                            if payload.is_empty() || payload[0] != 0x00 {
                                return None;
                            }
                            let proof = StreamAuthorizationProof::decode(&payload[1..]).ok()?;
                            let verified = crate::proof::verify_proof_with_cas(
                                &proof,
                                ca_certs.as_deref().map(|v| v.as_slice()),
                                active_token.as_deref(),
                            );
                            if !verified {
                                return None;
                            }
                            let portal_ok = crate::proof::verify_target_portal(&proof, &exp_portal)
                                || exp_sni
                                    .as_deref()
                                    .map(|s| crate::proof::verify_target_portal(&proof, s))
                                    .unwrap_or(false);
                            if !portal_ok {
                                return None;
                            }
                            Some(SwiishStream::with_proof(send, recv, Some(proof)))
                        }).await;

                        if let Ok(Some(stream)) = res {
                            let _ = tx.send(stream).await;
                        }
                    });
                }
            }
        }
    }
}
