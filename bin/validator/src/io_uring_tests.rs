//! Drives the validator's HTTP path on the io_uring runtime, which must never
//! enter a tokio runtime.

use crate::{
    config::{RelayerConfig, RelayerLeaderConfig},
    relayer,
};
use axum::{
    Router,
    http::{Method, Request, StatusCode},
    routing::post,
};
use bytes::Bytes;
use commonware_codec::Encode as _;
use commonware_cryptography::{Signer as _, sha256};
use commonware_cryptography_curve25519::signing as ed25519;
use commonware_formatting::hex;
use commonware_http::{
    client::{self, Client, collect_bounded},
    rt::Io,
    server,
};
use commonware_runtime::{
    Listener as _, Network as _, Runner as _, Spawner as _, Supervisor as _, iouring,
};
use constantinople_mempool::webserver::TxStatus;
use constantinople_primitives::{Transaction, TransactionPublicKey};
use http_body_util::Full;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Test-only trust anchor, server certificate for `localhost` and its key,
/// copied from commonware-http's TLS test fixtures.
const TLS_ROOT: &[u8] = include_bytes!("testdata/tls-root.der");
const TLS_CERT: &[u8] = include_bytes!("testdata/tls-localhost.der");
const TLS_KEY: &[u8] = include_bytes!("testdata/tls-localhost-key.der");

/// Panics if the caller runs inside a tokio runtime.
fn assert_no_tokio_runtime() {
    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "polled inside a tokio runtime"
    );
}

fn signed_batch() -> Bytes {
    let sender = ed25519::SigningKey::from_seed(1);
    let recipient = ed25519::SigningKey::from_seed(2).public_key();
    let transaction = Transaction::new(
        TransactionPublicKey::ed25519(sender.public_key()),
        TransactionPublicKey::ed25519(recipient),
        NonZeroU64::new(1).expect("non-zero"),
        0,
    )
    .seal_and_sign(&sender, b"io-uring-test", &mut sha256::Sha256::default());
    vec![transaction].encode()
}

fn request(method: Method, uri: String, body: Bytes) -> Request<Full<Bytes>> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Full::new(body))
        .expect("valid request")
}

/// A leader that answers every batch as finalized, counting the batches.
fn finalizing_leader(forwarded: Arc<AtomicUsize>) -> Router {
    Router::new().route(
        "/transactions",
        post(move || {
            let forwarded = forwarded.clone();
            async move {
                assert_no_tokio_runtime();
                forwarded.fetch_add(1, Ordering::SeqCst);
                let status = TxStatus::Finalized { height: 3 };
                (StatusCode::OK, serde_json::to_string(&status).unwrap())
            }
        }),
    )
}

/// Serves a relayer for `leader_url` and returns its address.
async fn start_relayer(
    context: &iouring::Context,
    leader_url: String,
    leader_tls: Option<Arc<ClientConfig>>,
) -> SocketAddr {
    let listener = context
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind relayer");
    let address = listener.local_addr().expect("relayer address");
    let (_, view_clock) = relayer::Observer::new();
    context.child("relayer").spawn(move |context| {
        relayer::serve_listener(
            context,
            listener,
            relayer::ServerConfig {
                listen: address,
                relayer: RelayerConfig {
                    leaders: vec![RelayerLeaderConfig {
                        public_key: "00".to_string(),
                        url: leader_url,
                    }],
                },
                account_reader: Arc::new(OnceLock::new()),
                view_clock,
                strategy: commonware_parallel::Sequential,
                max_batch_bytes: 8 * 1024 * 1024,
                leader_tls,
            },
        )
    });
    address
}

/// Submits a batch to the relayer and requires the leader's finalized status.
async fn submit_finalized(client: &Client<iouring::Context, Full<Bytes>>, relayer: SocketAddr) {
    let submit = request(
        Method::POST,
        format!("http://{relayer}/transactions"),
        signed_batch(),
    );
    let response = client.request(submit).await.expect("submit");
    assert_eq!(response.status(), StatusCode::OK);
    let body = collect_bounded(response.into_body(), 1024)
        .await
        .expect("body");
    let status: TxStatus = serde_json::from_slice(&body).expect("status");
    assert_eq!(status, TxStatus::Finalized { height: 3 });
}

#[test]
fn relayer_serves_and_forwards_without_tokio() {
    iouring::Runner::default().start(|context| async move {
        assert_no_tokio_runtime();
        let forwarded = Arc::new(AtomicUsize::new(0));
        let leader = finalizing_leader(forwarded.clone());
        let leader_listener = context
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind leader");
        let leader_address = leader_listener.local_addr().expect("leader address");
        context.child("leader").spawn(move |context| async move {
            server::serve(
                context,
                leader_listener,
                server::Config::default(),
                TowerToHyperService::new(leader),
            )
            .await
            .expect("leader serves");
        });
        let relayer = start_relayer(&context, format!("http://{leader_address}"), None).await;
        let client =
            Client::<_, Full<Bytes>>::new(context.child("client"), client::Config::default())
                .expect("client config");

        // The relayer decodes the batch, forwards it, and relays the result.
        submit_finalized(&client, relayer).await;
        assert_eq!(forwarded.load(Ordering::SeqCst), 1);

        // Account lookups are unavailable until the state database attaches.
        let public_key =
            TransactionPublicKey::ed25519(ed25519::SigningKey::from_seed(1).public_key());
        let account = request(
            Method::GET,
            format!("http://{relayer}/account/{}", hex(&public_key.encode())),
            Bytes::new(),
        );
        let response = client.request(account).await.expect("account");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_tokio_runtime();
    });
}

#[test]
fn relayer_forwards_to_https_leaders_without_tokio() {
    iouring::Runner::default().start(|context| async move {
        assert_no_tokio_runtime();

        // A leader behind TLS with a certificate for `localhost`.
        let forwarded = Arc::new(AtomicUsize::new(0));
        let leader = finalizing_leader(forwarded.clone());
        let mut server_tls =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("TLS versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(TLS_CERT)],
                    PrivatePkcs8KeyDer::from(TLS_KEY).into(),
                )
                .expect("server certificate");
        server_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
        let mut leader_listener = context
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind leader");
        let leader_port = leader_listener.local_addr().expect("leader address").port();
        context.child("leader").spawn(move |context| async move {
            loop {
                let (_, sink, stream) = leader_listener.accept().await.expect("accept");
                let acceptor = acceptor.clone();
                let leader = leader.clone();
                context.child("connection").spawn(move |_| async move {
                    let tls = acceptor
                        .accept(TokioIo::new(Io::new(sink, stream)))
                        .await
                        .expect("TLS handshake");
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), TowerToHyperService::new(leader))
                        .await;
                });
            }
        });

        // The relayer verifies the leader against the test trust anchor.
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(TLS_ROOT))
            .expect("trust anchor");
        let leader_tls =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
        let relayer = start_relayer(
            &context,
            format!("https://localhost:{leader_port}"),
            Some(Arc::new(leader_tls)),
        )
        .await;
        let client =
            Client::<_, Full<Bytes>>::new(context.child("client"), client::Config::default())
                .expect("client config");

        submit_finalized(&client, relayer).await;
        assert_eq!(forwarded.load(Ordering::SeqCst), 1);
        assert_no_tokio_runtime();
    });
}
