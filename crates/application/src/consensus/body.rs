//! Block body preparation and authentication.

use super::{INVALID_APPROVAL, INVALID_SIGNATURE, MALFORMED_TRANSACTION, Result};
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, telemetry::traces::TracedExt as _};
use commonware_utils::Participant;
use constantinople_auth::approval::Committee;
use constantinople_primitives::{
    LazySignedTransaction, approval, preload_transaction_slice, verify_transaction_batch,
};
use std::{future::Future, sync::Arc};
use tracing::info_span;

pub(super) type PreparedBody<H> = Arc<Vec<LazySignedTransaction<H>>>;

/// Starts transaction authentication, returning a future that resolves to the
/// outcome. The strategy may run the work inline.
pub(super) fn verify_authentication<H, St>(
    namespace: &'static [u8],
    body: PreparedBody<H>,
    mac: Option<(Arc<Committee>, Participant)>,
    coded_macs: bool,
    strategy: &St,
) -> impl Future<Output = Result<()>> + Send + 'static
where
    H: Hasher,
    St: Strategy,
{
    let span = info_span!("application.verify.signatures", txs = body.len().traced());
    let work_size = body.len();
    strategy.spawn(work_size, move |strategy| {
        span.in_scope(|| {
            let transactions = body.as_ref().as_slice();
            if !preload_transaction_slice(transactions, &strategy) {
                return Err(MALFORMED_TRANSACTION);
            }
            if let Some((committee, proposer)) = mac {
                // A proof anywhere requires detached verification of every MAC. A bare body
                // in a coded deployment gets a structural check before the outer vote gate.
                let has_proofs = transactions.iter().any(LazySignedTransaction::has_approval);
                if has_proofs || coded_macs {
                    let valid = if has_proofs {
                        approval::verify(namespace, transactions, &committee, proposer, &strategy)
                    } else {
                        approval::verify_coded(
                            namespace,
                            transactions,
                            &committee,
                            proposer,
                            &strategy,
                        )
                    };
                    return valid.then_some(()).ok_or(INVALID_APPROVAL);
                }
            }
            verify_transaction_batch::<H, _>(namespace, transactions, &strategy)
                .then_some(())
                .ok_or(INVALID_SIGNATURE)
        })
    })
}

#[tracing::instrument(name = "application.verify.wait", level = "info", skip_all)]
pub(super) async fn wait_for_timestamp<E>(runtime: E, deadline: std::time::SystemTime) -> Result<()>
where
    E: Clock,
{
    runtime.sleep_until(deadline).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Write as _};
    use commonware_cryptography_blake3::Blake3;
    use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::NZUsize;
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };

    /// The queued signature job owns its body, so dropping the verification future keeps the body
    /// alive until the job runs.
    #[test]
    fn cancelled_signature_wait_keeps_queued_body_alive() {
        deterministic::Runner::default().start(|_| async move {
            // Occupy both pool workers so the signature job stays queued
            // behind them until they are released.
            let pool = ThreadPoolBuilder::new(NZUsize!(2)).build().unwrap();
            let (entered_tx, entered_rx) = mpsc::channel();
            let mut releases = Vec::new();
            for _ in 0..2 {
                let entered = entered_tx.clone();
                let (release_tx, release_rx) = mpsc::channel();
                releases.push(release_tx);
                pool.spawn(move || {
                    let _ = entered.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                });
            }
            for _ in 0..2 {
                entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            let strategy = Rayon::with_pool(Arc::new(pool));

            // A lazily decoded transaction defers parsing, so any payload of
            // a valid length gives the job a body to own.
            let payload_size =
                constantinople_primitives::SignedTransaction::<Blake3>::WOTS_MIN_SIZE;
            let mut encoded = Vec::new();
            payload_size.write(&mut encoded);
            encoded.resize(encoded.len() + payload_size, 0xff);
            let body = Arc::new(vec![
                LazySignedTransaction::<Blake3>::decode(encoded).unwrap(),
            ]);
            let weak = Arc::downgrade(&body);

            // Start verification, then drop the caller's body and the future
            // while the job is still queued.
            let future = verify_authentication(
                b"queued-body-test",
                Arc::clone(&body),
                None,
                false,
                &strategy,
            );

            drop(body);
            drop(future);

            // The queued job holds the only remaining reference.
            assert_eq!(weak.strong_count(), 1);

            // Releasing the workers lets the job run and drop the last
            // reference.
            for release in releases {
                release.send(()).unwrap();
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while weak.strong_count() != 0 && Instant::now() < deadline {
                std::thread::yield_now();
            }
            assert!(weak.upgrade().is_none());
        });
    }
}
