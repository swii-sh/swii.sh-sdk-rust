use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::Duration;
use swiish_sdk::{Config, SwiishListener};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use std::env;
use std::fs;
use std::path::PathBuf;

fn get_free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn generate_ca_and_server_cert(dir: &PathBuf) -> (PathBuf, PathBuf, PathBuf) {
    let ca_cert = dir.join("ca.pem");
    let ca_key = dir.join("ca.key");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let csr_path = dir.join("server.csr");
    let ext_path = dir.join("ext.cnf");

    fs::write(
        &ext_path,
        "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();

    let run = |args: &[&str]| {
        let status = std::process::Command::new("openssl")
            .args(args)
            .status()
            .expect("failed to run openssl");
        assert!(status.success(), "openssl command failed with status {:?}", status.code());
    };

    run(&[
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", ca_key.to_str().unwrap(),
        "-out", ca_cert.to_str().unwrap(),
        "-days", "1", "-subj", "/CN=swiish-test-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
    ]);
    run(&[
        "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key_path.to_str().unwrap(),
        "-out", csr_path.to_str().unwrap(),
        "-subj", "/CN=localhost",
    ]);
    run(&[
        "x509", "-req", "-in", csr_path.to_str().unwrap(),
        "-CA", ca_cert.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(),
        "-CAcreateserial", "-out", cert_path.to_str().unwrap(),
        "-days", "1", "-extfile", ext_path.to_str().unwrap(),
    ]);

    (ca_cert, cert_path, key_path)
}

fn resolve_swiish_binary() -> Option<PathBuf> {
    if let Some(p) = env::var_os("SWIISH_BIN").map(PathBuf::from).filter(|p| p.exists()) {
        return Some(p);
    }
    if let Ok(mut dir) = env::current_dir() {
        let build_local = dir.join("build/swiish");
        if build_local.exists() {
            return Some(build_local);
        }
        if dir.pop() {
            let sibling = dir.join("swiish/build/swiish");
            if sibling.exists() {
                return Some(sibling);
            }
        }
    }
    None
}

#[tokio::test]
async fn test_sdk_e2e() {
    let Some(binary_path) = resolve_swiish_binary() else {
        eprintln!("skipping test_sdk_e2e: SWIISH_BIN not set and sibling swiish binary not found");
        return;
    };

    let tmp_dir = env::temp_dir().join(format!("swiish-test-rust-{}", std::process::id()));
    fs::create_dir_all(&tmp_dir).unwrap();
    
    let quic_port = get_free_port();
    let http_port = get_free_port();
    
    let (ca_path, cert_path, key_path) = generate_ca_and_server_cert(&tmp_dir);
    let config_path = tmp_dir.join("swiish.yaml");
    
    let config_content = format!(
r#"
log:
  level: "debug"
network:
  id: "test-net"
gateway:
  listen: "127.0.0.1:{}"
  domain: "localhost"
  protocols:
    http:
      enabled: true
      port: {}
auth:
  strategy: "token"
  token: "my-secret-token"
  cert: "{}"
  key: "{}"
"#,
        quic_port, http_port, cert_path.display(), key_path.display()
    );
    
    fs::write(&config_path, config_content).unwrap();
    
    let _proc = ChildGuard(Command::new(&binary_path)
        .env("SWIISH_CONFIG", &config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn gateway"));

    // Wait for gateway to start
    let mut connected = false;
    for _ in 0..100 {
        if std::net::TcpStream::connect(format!("127.0.0.1:{}", http_port)).is_ok() {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(connected, "Gateway failed to start");

    // Without a trusted CA or explicit insecure_skip_verify, a self-signed gateway must be rejected.
    let untrusted_cfg = Config::builder()
        .gateway_addr(format!("127.0.0.1:{}", quic_port))
        .server_name("localhost")
        .network_id("test-net")
        .auth_token("my-secret-token")
        .scheme("http")
        .name("rust-service.overlay")
        .build();
    assert!(
        SwiishListener::bind(untrusted_cfg).await.is_err(),
        "expected self-signed gateway to fail TLS verification when no CA or insecure_skip_verify is set"
    );

    // Start SDK Listener with real CA verification
    let config = Config::builder()
        .gateway_addr(format!("127.0.0.1:{}", quic_port))
        .server_name("localhost")
        .ca_cert(ca_path.to_str().unwrap())
        .network_id("test-net")
        .auth_token("my-secret-token")
        .scheme("http")
        .name("rust-service.overlay")
        .build();

    let listener = SwiishListener::bind(config).await.unwrap();

    tokio::spawn(async move {
        while let Ok(mut stream) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await {
                    let request = String::from_utf8_lossy(&buf[..n]);
                    assert!(request.contains("GET / HTTP/1.1"));
                    
                    let response = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nHello from Rust!";
                    tokio::io::AsyncWriteExt::write_all(&mut stream, response.as_bytes()).await.unwrap();
                    tokio::io::AsyncWriteExt::shutdown(&mut stream).await.unwrap();
                }
            });
        }
    });

    println!("Testing proxy...");
    let mut success = false;
    for i in 0..100 {
        println!("Attempt {}", i);
        if let Ok(mut client) = TcpStream::connect(format!("127.0.0.1:{}", http_port)).await {
            println!("Connected to gateway HTTP port");
            if let Err(e) = client.write_all(b"GET / HTTP/1.1\r\nHost: rust-service.overlay\r\nConnection: close\r\n\r\n").await {
                println!("write_all failed: {}", e);
                continue;
            }
            
            let mut data = Vec::new();
            match tokio::time::timeout(Duration::from_millis(1000), async {
                let mut buf = [0u8; 1024];
                loop {
                    match client.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if String::from_utf8_lossy(&data).contains("Hello from Rust!") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }).await {
                Ok(_) => {
                    let response = String::from_utf8_lossy(&data);
                    println!("Response: {}", response);
                    if response.contains("Hello from Rust!") {
                        success = true;
                        break;
                    }
                }
                Err(_) => println!("read timed out"),
            }
        } else {
            println!("Failed to connect to gateway HTTP port");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    
    // Clean up
    drop(_proc);
    let _ = fs::remove_dir_all(&tmp_dir);
    
    assert!(success, "Failed to get expected response from proxy");
}

#[tokio::test]
async fn test_sdk_custom_sni() {
    let Some(binary_path) = resolve_swiish_binary() else {
        eprintln!("skipping test_sdk_custom_sni: SWIISH_BIN not set and sibling swiish binary not found");
        return;
    };

    let tmp_dir = env::temp_dir().join(format!("swiish-test-rust-sni-{}", std::process::id()));
    fs::create_dir_all(&tmp_dir).unwrap();

    let quic_port = get_free_port();
    let http_port = get_free_port();

    let (ca_path, cert_path, key_path) = generate_ca_and_server_cert(&tmp_dir);
    let config_path = tmp_dir.join("swiish.yaml");

    let config_content = format!(
r#"
log:
  level: "debug"
network:
  id: "test-net"
gateway:
  listen: "127.0.0.1:{}"
  domain: "localhost"
  allowed_domains:
    - "*.example.test"
  protocols:
    http:
      enabled: true
      port: {}
auth:
  strategy: "token"
  token: "my-secret-token"
  cert: "{}"
  key: "{}"
"#,
        quic_port, http_port, cert_path.display(), key_path.display()
    );

    fs::write(&config_path, config_content).unwrap();

    let _proc = ChildGuard(Command::new(&binary_path)
        .env("SWIISH_CONFIG", &config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn gateway"));

    let mut connected = false;
    for _ in 0..100 {
        if std::net::TcpStream::connect(format!("127.0.0.1:{}", http_port)).is_ok() {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(connected, "Gateway failed to start");

    let config = Config::builder()
        .gateway_addr(format!("127.0.0.1:{}", quic_port))
        .server_name("localhost")
        .ca_cert(ca_path.to_str().unwrap())
        .network_id("test-net")
        .auth_token("my-secret-token")
        .scheme("http")
        .name("rust-internal")
        .tls_enabled(true)
        .tls_sni("rust-custom.example.test")
        .build();

    let listener = SwiishListener::bind(config).await.unwrap();

    tokio::spawn(async move {
        while let Ok(mut stream) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await {
                    let request = String::from_utf8_lossy(&buf[..n]);
                    assert!(request.contains("GET / HTTP/1.1"));

                    let response = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nHello from Rust custom SNI!";
                    tokio::io::AsyncWriteExt::write_all(&mut stream, response.as_bytes()).await.unwrap();
                    tokio::io::AsyncWriteExt::shutdown(&mut stream).await.unwrap();
                }
            });
        }
    });

    let mut success = false;
    for _ in 0..100 {
        if let Ok(mut client) = TcpStream::connect(format!("127.0.0.1:{}", http_port)).await {
            if client.write_all(b"GET / HTTP/1.1\r\nHost: rust-custom.example.test\r\nConnection: close\r\n\r\n").await.is_err() {
                continue;
            }
            let mut data = Vec::new();
            if tokio::time::timeout(Duration::from_millis(1000), async {
                let mut buf = [0u8; 1024];
                loop {
                    match client.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if String::from_utf8_lossy(&data).contains("Hello from Rust custom SNI!") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }).await.is_ok() {
                let response = String::from_utf8_lossy(&data);
                if response.contains("Hello from Rust custom SNI!") {
                    success = true;
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    drop(_proc);
    let _ = fs::remove_dir_all(&tmp_dir);

    assert!(success, "Failed to get expected custom SNI response from proxy");
}
