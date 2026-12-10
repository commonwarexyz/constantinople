//! Telemetry for the validator's io_uring runtime.
//!
//! Mirrors `commonware_runtime::tokio::telemetry::init`, except that the
//! `/metrics` server runs on the sidecar tokio runtime, because axum needs a
//! tokio reactor that the io_uring runtime does not provide. Scrapes encode the
//! io_uring runtime's registry from the sidecar thread.

use axum::{
    Router,
    body::Body,
    http::{Response, StatusCode, header},
    routing::get,
    serve,
};
use commonware_runtime::{
    Metrics as _, Spawner as _, Supervisor as _,
    iouring::Context,
    tokio::{
        telemetry::Logs,
        tracing::{Config as TracesConfig, export},
    },
};
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::TcpListener, runtime::Handle};
use tracing_subscriber::{Layer, Registry, filter::filter_fn, layer::SubscriberExt};

/// Initialize logging, trace export, and the metrics server.
///
/// If `metrics` is provided, serves the registry of `context` at
/// `/metrics` on that address. If `traces` is provided, enables
/// OpenTelemetry trace export.
pub fn init(
    context: Context,
    sidecar: Handle,
    logs: Logs,
    metrics: Option<SocketAddr>,
    traces: Option<TracesConfig>,
) {
    let log_layer = tracing_subscriber::fmt::layer()
        .with_line_number(true)
        .with_thread_ids(true)
        .with_file(true);
    let log_layer = if logs.json {
        log_layer.json().boxed()
    } else {
        log_layer.compact().boxed()
    };
    let log_layer = match &traces {
        None => log_layer
            .with_filter(filter_fn(move |metadata| {
                metadata.is_event() && *metadata.level() <= logs.level
            }))
            .boxed(),
        Some(_) => log_layer
            .with_filter(tracing_subscriber::EnvFilter::new(logs.level.to_string()))
            .boxed(),
    };

    // The exporter sends batches from threads of its own.
    let trace_layer = traces.map(|cfg| {
        let tracer = export(cfg).expect("Failed to initialize tracer");
        tracing_opentelemetry::layer()
            .with_tracer(tracer)
            .with_filter(tracing_subscriber::EnvFilter::new(logs.level.to_string()))
    });

    let registry = Registry::default().with(log_layer).with(trace_layer);
    tracing::subscriber::set_global_default(registry).expect("Failed to set subscriber");

    let Some(address) = metrics else {
        return;
    };
    let encoder = Arc::new(context.child("encoder"));
    let server = sidecar.spawn(async move {
        // A plain tokio listener keeps scrapes out of the runtime's network
        // metrics and timeouts.
        let listener = TcpListener::bind(address)
            .await
            .expect("Failed to bind metrics server");
        let app = Router::new().route(
            "/metrics",
            get(move || {
                let encoded = encoder.encode();
                async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
                        .body(Body::from(encoded))
                        .expect("Failed to create response")
                }
            }),
        );
        serve(listener, app.into_make_service())
            .await
            .expect("Could not serve metrics");
    });

    // The sidecar keeps a panicking task to itself. Watching the server from
    // the io_uring runtime fails the validator when it exits, as a failed
    // runtime task would.
    context.child("metrics").spawn(move |_| async move {
        let exit = server.await;
        panic!("metrics server exited: {exit:?}");
    });
}
