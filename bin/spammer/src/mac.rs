//! MAC workload setup and closed-loop submission to a fixed proposer per stream.

use crate::{
    JitterRng, RelayerModeConfig,
    accounts::generate_tagged_accounts,
    config::Mode,
    enroll::{Enroller, Issuer, Stream},
    jittered_batch_size, log_progress,
    signer::MacAccounts,
    submitter::{RelayerSubmitter, Stats, retry_backoff},
};
use bytes::Bytes;
use commonware_codec::Encode as _;
use commonware_formatting::{from_hex, hex};
use commonware_parallel::Strategy;
use commonware_utils::Participant;
use constantinople_auth::{
    PublicKey,
    local::{Network, VALIDATORS},
};
use reqwest::{Client, StatusCode};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet, spawn_blocking},
    time::Instant,
};
use tracing::info;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Term {
    Rotating,
    Stable(usize),
}

impl Term {
    fn parse(response: &str) -> Result<Self, &'static str> {
        let response = response.trim();
        if response == "rotating" {
            return Ok(Self::Rotating);
        }
        if !response.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("invalid /mac-proposer response");
        }
        let ordinal = response
            .parse::<usize>()
            .map_err(|_| "invalid /mac-proposer response")?;
        if ordinal >= VALIDATORS {
            return Err("stable proposer ordinal is outside the primary roster");
        }
        Ok(Self::Stable(ordinal))
    }

    /// Latch one term before creating any account material. Startup failures may
    /// retry the probe. A successful response fixes routing for the entire run.
    async fn get(relayer_url: &str) -> Result<Self, String> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("HTTP client must build");
        let url = format!("{}/mac-proposer", relayer_url.trim_end_matches('/'));
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut failures = 0;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("/mac-proposer startup deadline expired".to_string());
            }
            match client
                .get(&url)
                .timeout(remaining.min(Duration::from_secs(10)))
                .send()
                .await
            {
                Ok(mut response) if response.status() == StatusCode::OK => {
                    let mut body = Vec::new();
                    loop {
                        match response.chunk().await {
                            Ok(Some(chunk)) if body.len() + chunk.len() <= 32 => {
                                body.extend_from_slice(&chunk);
                            }
                            Ok(Some(_)) => return Err("invalid /mac-proposer response size".into()),
                            Ok(None) => {
                                let response = core::str::from_utf8(&body)
                                    .map_err(|_| "invalid /mac-proposer response text")?;
                                return Self::parse(response).map_err(str::to_string);
                            }
                            Err(_) => break,
                        }
                    }
                }
                Ok(response) if startup_retryable(response.status()) => {}
                Ok(response) => {
                    return Err(format!("/mac-proposer returned {}", response.status()));
                }
                Err(_) => {}
            }
            failures += 1;
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(retry_backoff(failures).min(remaining)).await;
        }
    }
}

fn startup_retryable(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
}

#[derive(Clone)]
struct Target {
    proposer: Participant,
    validator: String,
}

struct Committee {
    network: Network,
    // Indexed by sorted consensus participant ordinal.
    validators: Vec<String>,
    tag_keys: Vec<PublicKey>,
    issuers: Vec<Issuer>,
    // Preserves the configured round-robin order for a rotating term.
    rotation: Vec<usize>,
}

impl Committee {
    fn new(
        validators: &[String],
        tag_keys: &[String],
        enrollment_urls: &[String],
        mode: Mode,
    ) -> Result<Self, String> {
        if validators.len() != VALIDATORS || tag_keys.len() != VALIDATORS {
            return Err(format!(
                "MAC modes require all {VALIDATORS} primary identities and tag keys"
            ));
        }
        if mode == Mode::LocalMacs && enrollment_urls.len() != VALIDATORS {
            return Err(format!(
                "local MAC mode requires {VALIDATORS} enrollment URLs"
            ));
        }
        let mut entries = Vec::with_capacity(VALIDATORS);
        for (index, (validator, tag_key)) in validators.iter().zip(tag_keys).enumerate() {
            let identity = hex_key(validator)
                .ok_or_else(|| format!("primary identity {index} must be 32 hex-encoded bytes"))?;
            let key = hex_key(tag_key)
                .map(PublicKey::from)
                .ok_or_else(|| format!("primary tag key {index} must be 32 hex-encoded bytes"))?;
            entries.push((identity, key, index));
        }
        entries.sort_unstable_by_key(|(identity, _, _)| *identity);
        let roster: Vec<_> = entries
            .iter()
            .map(|(identity, key, _)| (*identity, *key))
            .collect();
        let network =
            Network::new(&roster).ok_or("MAC primary identities and tag keys must be distinct")?;
        let mut rotation = vec![0; VALIDATORS];
        let mut issuers = Vec::new();
        for (ordinal, (_, key, input_index)) in entries.iter().enumerate() {
            rotation[*input_index] = ordinal;
            if mode == Mode::LocalMacs {
                let url = &enrollment_urls[*input_index];
                let parsed = reqwest::Url::parse(url)
                    .map_err(|_| format!("invalid enrollment URL at index {input_index}"))?;
                if !matches!(parsed.scheme(), "http" | "https")
                    || parsed.host().is_none()
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                {
                    return Err(format!("invalid enrollment URL at index {input_index}"));
                }
                issuers.push(Issuer {
                    url: url.clone(),
                    key: *key,
                });
            }
        }
        Ok(Self {
            network,
            validators: roster.iter().map(|(identity, _)| hex(identity)).collect(),
            tag_keys: roster.into_iter().map(|(_, key)| key).collect(),
            issuers,
            rotation,
        })
    }

    fn target(&self, term: Term, index: usize) -> Target {
        let ordinal = match term {
            Term::Rotating => self.rotation[index % self.rotation.len()],
            Term::Stable(ordinal) => ordinal,
        };
        Target {
            proposer: Participant::from_usize(ordinal),
            validator: self.validators[ordinal].clone(),
        }
    }
}

fn hex_key(key: &str) -> Option<[u8; 32]> {
    from_hex(key)?.try_into().ok()
}

enum Generator<St> {
    Tagged {
        strategy: St,
        keys: Arc<[PublicKey]>,
    },
    Local(Enroller<St>),
}

impl<St: Strategy + 'static> Generator<St> {
    async fn generate(&self, streams: &[Stream]) -> Result<Vec<MacAccounts>, String> {
        match self {
            Self::Tagged { strategy, keys } => {
                let strategy = strategy.clone();
                let keys = keys.clone();
                let counts: Vec<_> = streams.iter().map(|stream| stream.count).collect();
                spawn_blocking(move || {
                    counts
                        .into_iter()
                        .map(|count| {
                            MacAccounts::Tagged(generate_tagged_accounts(&strategy, count, &keys))
                        })
                        .collect()
                })
                .await
                .map_err(|error| format!("MAC wallet generation task failed: {error}"))
            }
            Self::Local(enroller) => enroller
                .enroll(streams)
                .await
                .map(|rings| rings.into_iter().map(MacAccounts::Local).collect())
                .map_err(|error| format!("enrollment failed: {error}")),
        }
    }
}

pub async fn run(
    config: RelayerModeConfig,
    strategy: impl Strategy + 'static,
    stats: Arc<Stats>,
    mode: Mode,
    tag_keys: Vec<String>,
    enrollment_urls: Vec<String>,
) -> Result<(), String> {
    let committee = Committee::new(&config.relayer_targets, &tag_keys, &enrollment_urls, mode)?;
    let term = Term::get(&config.relayer_url).await?;
    let targets: Vec<_> = (0..config.relayer_submitters)
        .map(|index| committee.target(term, index))
        .collect();
    let streams: Vec<_> = targets
        .iter()
        .map(|target| Stream {
            proposer: target.proposer,
            count: config.accounts_count,
        })
        .collect();
    let generator = Arc::new(match mode {
        Mode::Macs => Generator::Tagged {
            strategy: strategy.clone(),
            keys: committee.tag_keys.into(),
        },
        Mode::LocalMacs => Generator::Local(Enroller::new(
            strategy.clone(),
            committee.network,
            committee.issuers,
        )),
        Mode::Signatures => unreachable!("signature runs use the WOTS+C pipeline"),
    });
    info!(
        ?mode,
        ?term,
        submitters = streams.len(),
        accounts = config.accounts_count,
        accounts_jitter = config.accounts_jitter,
        presigned_batches = config.presigned_batches,
        "preparing MAC wallet rings"
    );

    let accounts = generator.generate(&streams).await?;
    let mut prepared = Vec::with_capacity(streams.len());
    for (index, ((target, stream), accounts)) in
        targets.into_iter().zip(streams).zip(accounts).enumerate()
    {
        let signer = MacSigner {
            strategy: strategy.clone(),
            proposer: target.proposer,
            value: config.value,
            jitter: config.accounts_jitter,
            seed: config.account_offset(index).wrapping_add(1),
            depth: config.presigned_batches,
        };
        let submitter =
            RelayerSubmitter::new_mac(config.relayer_url.clone(), stats.clone(), target.validator);
        let (producer, batches) = signer.spawn(accounts);
        prepared.push((index, signer, stream, submitter, producer, batches));
    }

    // Wait until every stream has an active wallet ring and its first batch.
    let mut ready = Vec::with_capacity(prepared.len());
    for (index, signer, stream, submitter, producer, mut batches) in prepared {
        let first = batches
            .recv()
            .await
            .ok_or_else(|| format!("MAC stream {index} presigner stopped"))?;
        ready.push((index, signer, stream, submitter, producer, batches, first));
    }

    let start = std::time::Instant::now();
    info!(?mode, ?term, submitters = ready.len(), "starting MAC load");
    let mut tasks = JoinSet::new();
    for (index, signer, stream, submitter, producer, batches, first) in ready {
        let generator = generator.clone();
        tasks.spawn(async move {
            let mut generation = (producer, batches, first);
            loop {
                signer
                    .submit(&submitter, generation)
                    .await
                    .map_err(|error| {
                        format!(
                            "MAC stream {index} pinned to proposer {}: {error}",
                            stream.proposer.get()
                        )
                    })?;
                let ring = generator
                    .generate(&[stream])
                    .await?
                    .pop()
                    .expect("one generated ring");
                let (producer, mut batches) = signer.spawn(ring);
                let first = batches
                    .recv()
                    .await
                    .ok_or_else(|| format!("MAC stream {index} presigner stopped"))?;
                generation = (producer, batches, first);
            }
        });
    }

    tokio::select! {
        _ = log_progress(&stats, start) => unreachable!("progress loop runs with the workload"),
        stopped = tasks.join_next() => match stopped {
            Some(Ok(result)) => result,
            Some(Err(error)) => Err(format!("MAC stream task failed: {error}")),
            None => Err("no MAC streams started".to_string()),
        }
    }
}

type Batch = (u64, Bytes);
type Generation = (JoinHandle<()>, mpsc::Receiver<Batch>, Batch);

struct MacSigner<St> {
    strategy: St,
    proposer: Participant,
    value: core::num::NonZeroU64,
    jitter: f64,
    seed: u64,
    depth: usize,
}

impl<St: Strategy + 'static> MacSigner<St> {
    fn spawn(&self, accounts: MacAccounts) -> (JoinHandle<()>, mpsc::Receiver<Batch>) {
        let (sender, receiver) = mpsc::channel(self.depth);
        let Self {
            strategy,
            proposer,
            value,
            jitter,
            seed,
            ..
        } = self;
        let strategy = strategy.clone();
        let (proposer, value, jitter, seed) = (*proposer, *value, *jitter, *seed);
        let producer = tokio::spawn(async move {
            let accounts = Arc::new(accounts);
            let mut rng = JitterRng::new(seed);
            let mut next = 0;
            // The producer waits for queue capacity without using a blocking thread.
            while let Ok(permit) = sender.reserve().await {
                let count = jittered_batch_size(accounts.len(), jitter, &mut rng);
                let accounts = accounts.clone();
                let strategy = strategy.clone();
                let (end, body) = spawn_blocking(move || {
                    let body = accounts
                        .batch(&strategy, proposer, value, &mut next, count)
                        .encode();
                    (next, body)
                })
                .await
                .expect("MAC presigner task failed");
                next = end;
                permit.send((count as u64, body));
            }
        });
        (producer, receiver)
    }

    /// A ring only advances after a complete acknowledgment. On a dropped or
    /// partial batch, retire the ring and every payment built on it.
    async fn submit(
        &self,
        submitter: &RelayerSubmitter,
        generation: Generation,
    ) -> Result<(), String> {
        let (producer, mut batches, mut batch) = generation;
        loop {
            let (count, body) = batch;
            if !submitter
                .submit_mac(count, body)
                .await
                .map_err(|error| error.to_string())?
            {
                drop(batches);
                producer
                    .await
                    .map_err(|error| format!("MAC presigner task failed: {error}"))?;
                return Ok(());
            }
            batch = batches.recv().await.ok_or("MAC presigner stopped")?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroll::tests::Validators;
    use commonware_parallel::Sequential;
    use std::num::NonZeroU64;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
    };

    #[test]
    fn stable_term_pins_all_180_streams_and_rotation_preserves_input_order() {
        let validators = Validators::new();
        let identities: Vec<_> = (0..VALIDATORS)
            .rev()
            .map(|ordinal| hex(&[ordinal as u8; 32]))
            .collect();
        let keys: Vec<_> = validators
            .secrets
            .iter()
            .rev()
            .map(|secret| hex(secret.public_key().as_ref()))
            .collect();
        let urls: Vec<_> = (0..VALIDATORS)
            .rev()
            .map(|ordinal| format!("http://node-{ordinal}:8080"))
            .collect();
        let committee = Committee::new(&identities, &keys, &urls, Mode::LocalMacs).unwrap();
        let stable = Term::parse("37\n").unwrap();
        let rotating = Term::parse("rotating").unwrap();

        for index in 0..180 {
            let target = committee.target(stable, index);
            assert_eq!(target.proposer, Participant::new(37));
            assert_eq!(target.validator, hex(&[37; 32]));
            let ordinal = VALIDATORS - 1 - index % VALIDATORS;
            let target = committee.target(rotating, index);
            assert_eq!(target.proposer, Participant::from_usize(ordinal));
            assert_eq!(target.validator, identities[index % VALIDATORS]);
            assert_eq!(
                committee.issuers[ordinal].key,
                validators.secrets[ordinal].public_key()
            );
            assert_eq!(committee.issuers[ordinal].url, urls[index % VALIDATORS]);
        }
        assert!(Term::parse("50").is_err());
        assert!(Term::parse("unknown").is_err());
        assert!(Committee::new(&identities, &keys, &[], Mode::LocalMacs).is_err());
        assert!(Committee::new(&identities, &keys[..49], &[], Mode::Macs).is_err());
        let mut duplicate = identities;
        duplicate[1] = duplicate[0].clone();
        assert!(Committee::new(&duplicate, &keys, &urls, Mode::LocalMacs).is_err());
    }

    #[tokio::test]
    async fn proposer_probe_retries_startup_and_latches_the_first_success() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (status, body) in [("503 Service Unavailable", ""), ("200 OK", "49")] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                assert!(request.starts_with(b"GET /mac-proposer HTTP/1.1\r\n"));
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });

        let term = tokio::time::timeout(Duration::from_secs(2), Term::get(&url))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(term, Term::Stable(49));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn mac_presigner_respects_queue_capacity_and_releases_the_ring_when_closed() {
        let validators = Validators::new();
        let strategy = Sequential;
        let keys: Vec<_> = validators
            .secrets
            .iter()
            .map(|secret| secret.public_key())
            .collect();
        let accounts = MacAccounts::Tagged(generate_tagged_accounts(&strategy, 2, &keys));
        let signer = MacSigner {
            strategy,
            proposer: Participant::new(2),
            value: NonZeroU64::MIN,
            jitter: 0.0,
            seed: 74123,
            depth: 2,
        };
        let (producer, batches) = signer.spawn(accounts);
        tokio::time::timeout(Duration::from_secs(2), async {
            while batches.len() < signer.depth {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("MAC queue fills");
        assert_eq!(batches.len(), signer.depth);
        drop(batches);
        tokio::time::timeout(Duration::from_secs(2), producer)
            .await
            .expect("closing the queue releases the MAC ring")
            .unwrap();
    }
}
