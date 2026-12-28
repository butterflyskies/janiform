//! Exercise the real Postgres connection, including SSLRequest, certificate
//! verification and the encrypted startup exchange. The loopback peer accepts
//! the session but refuses the first query, so no database or schema is needed.
//! Testing with SQLx on ring and the peer on AWS-LC left the connection
//! working but failed the dual-offer check (X25519 instead of X25519MLKEM768).

#![cfg(feature = "postgres")]

#[path = "common/pq_tls/mod.rs"]
mod pq_tls;

use janiform::{PostgresCode, PostgresConfig, PostgresError};
use rustls::{crypto::CryptoProvider, NamedGroup, ServerConfig};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

const LIMIT: Duration = Duration::from_secs(15);

async fn payload(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let len = stream.read_u32().await.unwrap();
    assert!((4..=65536).contains(&len));
    let mut payload = vec![0; len as usize - 4];
    stream.read_exact(&mut payload).await.unwrap();
    payload
}

const TRUST: &str = "&sslrootcert=tests/common/pq_tls/ca.pem";

async fn setup(parameters: &str) -> (TcpListener, PostgresConfig) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // Pin the address too so PGHOSTADDR cannot divert the connection.
    let pg = PostgresConfig::new(format!(
        "postgres://test:test@{address}/test?hostaddr=127.0.0.1{parameters}"
    ));
    (listener, pg)
}

async fn upgrade(
    listener: TcpListener,
    config: Arc<ServerConfig>,
) -> std::io::Result<TlsStream<TcpStream>> {
    let mut socket = listener.accept().await.unwrap().0;
    // PostgreSQL SSLRequest, then the server's one-byte acceptance.
    assert_eq!(payload(&mut socket).await, 80_877_103_u32.to_be_bytes());
    socket.write_all(b"S").await.unwrap();
    TlsAcceptor::from(config).accept(socket).await
}

async fn serve(listener: TcpListener, config: Arc<ServerConfig>) -> NamedGroup {
    let mut tls = upgrade(listener, config).await.unwrap();
    let startup = payload(&mut tls).await;
    assert!(startup.starts_with(&196_608_u32.to_be_bytes())); // protocol 3.0
    let group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .unwrap()
        .name();

    // AuthenticationOk, ReadyForQuery. Receiving a query after this
    // proves the driver completed startup over this very connection.
    tls.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")
        .await
        .unwrap();
    tls.flush().await.unwrap();
    assert_eq!(tls.read_u8().await.unwrap(), b'Q');
    assert!(payload(&mut tls).await.starts_with(b"BEGIN"));
    let error = b"SERROR\0C42501\0Mread only\0\0";
    tls.write_all(b"E").await.unwrap();
    tls.write_u32(4 + u32::try_from(error.len()).unwrap())
        .await
        .unwrap();
    tls.write_all(error).await.unwrap();
    tls.write_all(b"Z\0\0\0\x05I").await.unwrap();
    tls.flush().await.unwrap();
    group
}

async fn expect_rejection(parameters: &str, config: Arc<ServerConfig>) {
    let (listener, pg) = setup(parameters).await;
    let (rejected, result) = timeout(LIMIT, async {
        tokio::join!(
            async { upgrade(listener, config).await.is_err() },
            pg.migrate()
        )
    })
    .await
    .unwrap();
    assert!(rejected);
    assert!(result.is_err());
}

async fn expect_query(parameters: &str, config: Arc<ServerConfig>, expected: NamedGroup) {
    let (listener, pg) = setup(parameters).await;
    let (group, result) = timeout(LIMIT, async {
        tokio::join!(serve(listener, config), pg.migrate())
    })
    .await
    .unwrap();
    assert_eq!(group, expected);
    assert!(
        matches!(&result, Err(PostgresError::Backend {code: PostgresCode::Sqlstate(code), ..}) if code == "42501"),
        "{result:?}"
    );
}

// A default provider is process-wide and cannot be uninstalled. Keep the
// provider and libpq environment local to one child per host configuration.
#[tokio::test]
async fn verify_ca_requires_a_host_provider_before_connecting() {
    const HOST: &str = "JANIFORM_PG_TLS_TEST";
    let Ok(host) = std::env::var(HOST) else {
        for state in ["none", "ring", "aws-lc"] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            for key in std::env::vars_os().map(|(key, _)| key) {
                if key.to_string_lossy().starts_with("PG") {
                    child.env_remove(key);
                }
            }
            let output = child
                .args([
                    "--exact",
                    "verify_ca_requires_a_host_provider_before_connecting",
                    "--nocapture",
                ])
                .env(HOST, state)
                .env("PGSSLMODE", "verify-ca")
                .env_remove("SSL_CERT_DIR")
                .env_remove("SSL_CERT_FILE")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("provider checks complete"),
                "{state}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return;
    };

    assert!(CryptoProvider::get_default().is_none());
    if host == "none" {
        // An unnamed TCP mode overrides PGSSLMODE with verify-full.
        for (hybrid, expected) in [
            (true, NamedGroup::X25519MLKEM768),
            (false, NamedGroup::X25519),
        ] {
            expect_query(TRUST, pq_tls::listener(hybrid), expected).await;
        }
        expect_rejection(TRUST, pq_tls::wrong_host()).await;
        let (listener, pg) = setup("&sslmode=verify-ca").await;
        timeout(LIMIT, async {
            tokio::select! {
                _ = listener.accept() => panic!("connected before checking verify-ca"),
                () = async {
                    assert!(matches!(pg.migrate().await, Err(PostgresError::VerifyCaProviderMissing)));
                    assert!(matches!(pg.grant_store().await, Err(PostgresError::VerifyCaProviderMissing)));
                } => {}
            }
        }).await.unwrap();
        // A socket URL inherits PGSSLMODE, unless the URL names a mode.
        for mode in ["", "&sslmode=verify-full&ssl-mode=VERIFY-CA"] {
            let pg = PostgresConfig::new(format!(
                "postgres://test:test@localhost/test?host=/dev/null{mode}"
            ));
            assert!(matches!(
                pg.migrate().await,
                Err(PostgresError::VerifyCaProviderMissing)
            ));
        }
        assert!(CryptoProvider::get_default().is_none());
    } else {
        let provider = match host.as_str() {
            "ring" => rustls::crypto::ring::default_provider(),
            "aws-lc" => rustls::crypto::aws_lc_rs::default_provider(),
            _ => panic!("unknown host state"),
        };
        provider.install_default().unwrap();
        // verify-ca checks the chain, not the name. The verifier's host
        // provider must not replace SQLx's explicit handshake provider.
        expect_query(
            &format!("{TRUST}&sslmode=verify-ca"),
            pq_tls::wrong_host(),
            NamedGroup::X25519MLKEM768,
        )
        .await;
        expect_rejection("&sslmode=verify-ca", pq_tls::listener(true)).await;
    }
    println!("provider checks complete");
}
