//! Enrollment of local-admission accounts with every validator.
//!
//! Each account asks every validator, as an issuer, for a credential bound to
//! its designated proposer. Requests to one issuer carry up to `MAX_ENROLL`
//! accounts. Chunks of accounts move through three stages: key agreement and
//! requests on the Rayon strategy, one call per issuer, and opening the
//! replies on the strategy again. A bounded number of chunks is in flight at
//! once, which overlaps the stages and bounds memory.
//!
//! An account keeps the key it shares with each issuer only while its chunk is
//! in flight. Afterwards it holds its credentials and the key it shares with
//! its proposer, which authenticates its submissions.

use crate::{accounts::LocalAccount, submitter::retry_backoff};
use bytes::{Bytes, BytesMut};
use commonware_codec::{Decode as _, Encode as _, EncodeSize as _, FixedSize as _, RangeCfg};
use commonware_parallel::Strategy;
use commonware_utils::Participant;
use constantinople_auth::{
    PrivateKey, PublicKey, SharedKey,
    local::{MAX_ENROLL, Network, Reply, Request, Wallet},
};
use constantinople_primitives::{AccountKey, TRANSACTION_NAMESPACE, TransactionPublicKey};
use core::{fmt, ops::Range};
use reqwest::{StatusCode, header::CONTENT_TYPE};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::Semaphore,
    task::{JoinSet, spawn_blocking},
};
use tracing::{info, warn};

/// Chunks of accounts in flight at once.
///
/// A full chunk holds about 146 MB of replies from 50 issuers, plus the
/// requests and shared keys. The same cap applies to ring replacements.
const CHUNKS_IN_FLIGHT: usize = 4;

/// How long an issuer may stay unreachable before enrollment fails. This
/// covers validators that are still starting.
const DEADLINE: Duration = Duration::from_secs(600);

/// How long one call may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a connection may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A validator as an account enrolls with it.
#[derive(Clone, Debug)]
pub struct Issuer {
    /// Base URL of the validator's enrollment endpoint.
    pub url: String,
    /// The validator's X25519 key.
    pub key: PublicKey,
}

/// The accounts of one submitter, enrolled for its fixed proposer.
#[derive(Clone, Copy, Debug)]
pub struct Stream {
    pub proposer: Participant,
    pub count: u32,
}

/// Why enrollment failed.
#[derive(Debug)]
pub enum Error {
    /// The issuer's X25519 key is a low-order point.
    LowOrder { issuer: usize },
    /// The issuer refused a batch.
    Refused { issuer: usize, status: StatusCode },
    /// The issuer stayed unreachable past the deadline.
    Unavailable {
        issuer: usize,
        attempts: u32,
        last: String,
    },
    /// The issuer's reply body is not the length of one reply per request,
    /// or its length is not declared up front.
    Length { issuer: usize, expected: usize },
    /// The issuer's replies do not decode as one per request.
    Malformed {
        issuer: usize,
        error: commonware_codec::Error,
    },
    /// A reply of the issuer does not open under the account's key.
    Credential { issuer: usize, account: PublicKey },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LowOrder { issuer } => write!(f, "issuer {issuer} has a low-order X25519 key"),
            Self::Refused { issuer, status } => {
                write!(f, "issuer {issuer} refused enrollment with status {status}")
            }
            Self::Unavailable {
                issuer,
                attempts,
                last,
            } => write!(
                f,
                "issuer {issuer} unavailable after {attempts} attempts: {last}"
            ),
            Self::Length { issuer, expected } => write!(
                f,
                "issuer {issuer} sent a reply body other than {expected} declared bytes"
            ),
            Self::Malformed { issuer, error } => {
                write!(f, "issuer {issuer} sent malformed replies: {error}")
            }
            Self::Credential { issuer, account } => {
                write!(f, "issuer {issuer} sent account {account} a bad credential")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Enrolls accounts with every issuer.
#[derive(Clone)]
pub struct Enroller<St> {
    strategy: St,
    network: Network,
    /// In participant order.
    issuers: Arc<[Issuer]>,
    http: reqwest::Client,
    /// Accounts per call.
    batch: usize,
    chunks_in_flight: usize,
    permits: Arc<Semaphore>,
    deadline: Duration,
}

/// A chunk of accounts whose requests are ready.
struct Prepared {
    accounts: Vec<Pending>,
    /// Indexed by issuer, then account.
    requests: Vec<Vec<Request>>,
    /// The encoded requests of each issuer.
    bodies: Vec<Bytes>,
}

/// An account waiting for its credentials.
struct Pending {
    public_key: PublicKey,
    /// The key the account shares with each issuer, in participant order.
    keys: Vec<SharedKey>,
}

impl<St: Strategy> Enroller<St> {
    /// Enrolls with `issuers`, given in participant order, using `strategy`
    /// for key agreement and credentials.
    pub fn new(strategy: St, network: Network, issuers: Vec<Issuer>) -> Self {
        let issuers = issuers
            .into_iter()
            .map(|issuer| Issuer {
                url: issuer.url.trim_end_matches('/').to_string(),
                ..issuer
            })
            .collect();
        let http = reqwest::Client::builder()
            .timeout(CALL_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("HTTP client must build");
        Self {
            strategy,
            network,
            issuers,
            http,
            batch: MAX_ENROLL,
            chunks_in_flight: CHUNKS_IN_FLIGHT,
            permits: Arc::new(Semaphore::new(CHUNKS_IN_FLIGHT)),
            deadline: DEADLINE,
        }
    }

    /// Enrolls fresh accounts for every stream, returning them in stream order.
    pub async fn enroll(&self, streams: &[Stream]) -> Result<Vec<Vec<LocalAccount>>, Error> {
        assert!(
            (1..=MAX_ENROLL).contains(&self.batch),
            "enrollment batches hold 1 to {MAX_ENROLL} accounts"
        );
        let chunks: Vec<(usize, Range<u32>)> = streams
            .iter()
            .enumerate()
            .flat_map(|(index, stream)| {
                chunks(stream.count, self.batch).map(move |accounts| (index, accounts))
            })
            .collect();
        let total: u64 = streams.iter().map(|stream| u64::from(stream.count)).sum();
        info!(
            accounts = total,
            issuers = self.issuers.len(),
            chunks = chunks.len(),
            batch = self.batch,
            "enrolling accounts"
        );

        let start = Instant::now();
        let mut enrolled: Vec<Option<Vec<LocalAccount>>> = chunks.iter().map(|_| None).collect();
        let mut queue = chunks.iter().cloned().enumerate();
        let mut tasks = JoinSet::new();
        let mut done = 0u64;
        let mut logged = Instant::now();
        loop {
            while tasks.len() < self.chunks_in_flight {
                let Some((index, (stream, accounts))) = queue.next() else {
                    break;
                };
                let enroller = self.clone();
                let stream = streams[stream];
                tasks.spawn(async move { (index, enroller.chunk(stream, accounts).await) });
            }
            let Some(joined) = tasks.join_next().await else {
                break;
            };
            let (index, accounts) = joined.expect("enrollment task must not panic");
            let accounts = accounts?;
            done += accounts.len() as u64;
            enrolled[index] = Some(accounts);
            if logged.elapsed() >= Duration::from_secs(5) {
                logged = Instant::now();
                info!(enrolled = done, accounts = total, "enrolling accounts");
            }
        }

        let elapsed = start.elapsed().as_secs_f64();
        let requests = total * self.issuers.len() as u64;
        info!(
            accounts = total,
            requests,
            elapsed_s = format!("{elapsed:.1}"),
            accounts_per_s = format!("{:.0}", total as f64 / elapsed),
            requests_per_s = format!("{:.0}", requests as f64 / elapsed),
            "enrolled accounts"
        );

        let mut accounts: Vec<Vec<LocalAccount>> = streams
            .iter()
            .map(|stream| Vec::with_capacity(stream.count as usize))
            .collect();
        for ((stream, _), chunk) in chunks.into_iter().zip(enrolled) {
            accounts[stream].extend(chunk.expect("every chunk is enrolled"));
        }
        Ok(accounts)
    }

    /// Enrolls the accounts at `indices` of `stream`.
    async fn chunk(self, stream: Stream, indices: Range<u32>) -> Result<Vec<LocalAccount>, Error> {
        let _permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .expect("enrollment permits stay open");
        let proposer = stream.proposer;
        let enroller = self.clone();
        let Prepared {
            accounts,
            requests,
            bodies,
        } = spawn_blocking(move || enroller.prepare(stream, indices))
            .await
            .expect("preparing requests must not panic")?;

        let mut calls = JoinSet::new();
        for (issuer, body) in bodies.into_iter().enumerate() {
            let enroller = self.clone();
            let count = accounts.len();
            calls.spawn(async move { (issuer, enroller.call(issuer, body, count).await) });
        }
        let mut replies: Vec<Vec<Reply>> = self.issuers.iter().map(|_| Vec::new()).collect();
        while let Some(joined) = calls.join_next().await {
            let (issuer, batch) = joined.expect("enrollment call must not panic");
            replies[issuer] = batch?;
        }

        spawn_blocking(move || self.open(proposer, accounts, &requests, &replies))
            .await
            .expect("opening credentials must not panic")
    }

    /// Agrees keys with every issuer and builds the requests of the accounts
    /// at `indices` of `stream`.
    fn prepare(&self, stream: Stream, indices: Range<u32>) -> Result<Prepared, Error> {
        let rows = self.strategy.try_map_collect_vec(indices, |_| {
            request(self.network, &self.issuers, stream.proposer)
        })?;
        let mut accounts = Vec::with_capacity(rows.len());
        let mut requests: Vec<Vec<Request>> = self
            .issuers
            .iter()
            .map(|_| Vec::with_capacity(rows.len()))
            .collect();
        for (account, row) in rows {
            accounts.push(account);
            for (column, request) in requests.iter_mut().zip(row) {
                column.push(request);
            }
        }
        let bodies = requests.iter().map(|column| column.encode()).collect();
        Ok(Prepared {
            accounts,
            requests,
            bodies,
        })
    }

    /// Opens the credentials of every account.
    fn open(
        &self,
        proposer: Participant,
        accounts: Vec<Pending>,
        requests: &[Vec<Request>],
        replies: &[Vec<Reply>],
    ) -> Result<Vec<LocalAccount>, Error> {
        self.strategy
            .try_map_collect_vec(accounts.into_iter().enumerate(), |(index, account)| {
                open(self.network, proposer, account, index, requests, replies)
            })
    }

    /// Posts the requests in `body` to `issuer` until it replies or the
    /// deadline passes. The requests are deterministic, so a retry fetches the
    /// same credentials.
    async fn call(&self, issuer: usize, body: Bytes, count: usize) -> Result<Vec<Reply>, Error> {
        let url = format!("{}/enroll", self.issuers[issuer].url);
        let deadline = tokio::time::Instant::now() + self.deadline;
        let mut attempts = 0;
        let mut last = String::new();
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(Error::Unavailable {
                    issuer,
                    attempts,
                    last,
                });
            }
            attempts += 1;
            let response = self
                .http
                .post(&url)
                .header(CONTENT_TYPE, "application/octet-stream")
                .timeout(remaining.min(CALL_TIMEOUT))
                .body(body.clone())
                .send()
                .await;
            last = match response {
                Ok(response) if response.status() == StatusCode::OK => {
                    let expected = count.encode_size() + count * Reply::SIZE;
                    if response.content_length() != Some(expected as u64) {
                        return Err(Error::Length { issuer, expected });
                    }
                    match read(response, expected).await {
                        Ok(Some(bytes)) => {
                            return Vec::<Reply>::decode_cfg(
                                bytes,
                                &(RangeCfg::new(count..=count), ()),
                            )
                            .map_err(|error| Error::Malformed { issuer, error });
                        }
                        Ok(None) => return Err(Error::Length { issuer, expected }),
                        Err(error) => error.without_url().to_string(),
                    }
                }
                Ok(response) if retryable(response.status()) => {
                    format!("status {}", response.status())
                }
                Ok(response) => {
                    return Err(Error::Refused {
                        issuer,
                        status: response.status(),
                    });
                }
                Err(error) => error.without_url().to_string(),
            };

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let backoff = retry_backoff(attempts).min(remaining);
            warn!(
                issuer,
                error = last,
                backoff_ms = backoff.as_millis(),
                "enrollment call failed, retrying"
            );
            tokio::time::sleep(backoff).await;
        }
    }
}

/// Reads a body of exactly `expected` bytes, allocating no more. Returns
/// `None` for any other length.
async fn read(
    mut response: reqwest::Response,
    expected: usize,
) -> Result<Option<Bytes>, reqwest::Error> {
    let mut body = BytesMut::with_capacity(expected);
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > expected - body.len() {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body.len() == expected).then(|| body.freeze()))
}

/// Splits `count` accounts into consecutive ranges of at most `batch`.
fn chunks(count: u32, batch: usize) -> impl Iterator<Item = Range<u32>> {
    let batch = u32::try_from(batch).expect("batches fit in u32");
    (0..count)
        .step_by(batch as usize)
        .map(move |start| start..count.min(start.saturating_add(batch)))
}

/// Whether a call that failed with `status` may succeed later.
fn retryable(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
}

/// A fresh account and its request to each issuer.
fn request(
    network: Network,
    issuers: &[Issuer],
    proposer: Participant,
) -> Result<(Pending, Vec<Request>), Error> {
    let secret = PrivateKey::random(&mut commonware_utils::sys_rng());
    let public_key = secret.public_key();
    let keys = issuers
        .iter()
        .enumerate()
        .map(|(issuer, Issuer { key, .. })| {
            secret
                .with_validator(TRANSACTION_NAMESPACE, key)
                .ok_or(Error::LowOrder { issuer })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let requests = keys
        .iter()
        .enumerate()
        .map(|(issuer, key)| {
            Request::new(
                network,
                Participant::from_usize(issuer),
                proposer,
                public_key,
                key,
            )
        })
        .collect();
    Ok((Pending { public_key, keys }, requests))
}

/// Opens the replies to the account at `index` and keeps only the key it
/// shares with `proposer`.
fn open(
    network: Network,
    proposer: Participant,
    account: Pending,
    index: usize,
    requests: &[Vec<Request>],
    replies: &[Vec<Reply>],
) -> Result<LocalAccount, Error> {
    let Pending {
        public_key,
        mut keys,
    } = account;
    // A fallible collect grows to 64 slots for 50 issuers. Each unused
    // slot reserves 672 bytes for the entire lifetime of this wallet.
    let mut credentials = Vec::with_capacity(keys.len());
    for (issuer, key) in keys.iter().enumerate() {
        let credential = requests[issuer][index]
            .open(
                network,
                Participant::from_usize(issuer),
                key,
                &replies[issuer][index],
            )
            .ok_or(Error::Credential {
                issuer,
                account: public_key,
            })?;
        credentials.push(credential);
    }
    let key = keys.swap_remove(usize::from(proposer));
    let sender = TransactionPublicKey::local_mac(public_key, proposer);
    let address = AccountKey::from_public_key(&sender);
    Ok(LocalAccount {
        sender,
        address,
        key,
        wallet: Wallet::new(network, proposer, public_key, credentials),
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use commonware_codec::Copying;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use constantinople_auth::local::{Node, NodeKeys, VALIDATORS};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    /// A full roster of validators that issue credentials.
    pub struct Validators {
        pub network: Network,
        pub secrets: Vec<PrivateKey>,
        pub nodes: Vec<Node>,
    }

    impl Validators {
        pub fn new() -> Self {
            let mut rng = test_rng();
            let secrets: Vec<_> = (0..VALIDATORS)
                .map(|_| PrivateKey::random(&mut rng))
                .collect();
            let roster: Vec<_> = secrets
                .iter()
                .enumerate()
                .map(|(index, secret)| {
                    let mut identity = [0u8; 32];
                    identity[0] = u8::try_from(index).expect("small roster");
                    (identity, secret.public_key())
                })
                .collect();
            let network = Network::new(&roster).expect("roster is valid");
            let nodes = NodeKeys::generate(&mut rng)
                .into_iter()
                .enumerate()
                .map(|(index, keys)| Node::new(network, Participant::from_usize(index), keys))
                .collect();
            Self {
                network,
                secrets,
                nodes,
            }
        }

        /// The issuers, reached at `{base}/{index}`.
        pub fn issuers(&self, base: &str) -> Vec<Issuer> {
            self.secrets
                .iter()
                .enumerate()
                .map(|(index, secret)| Issuer {
                    url: format!("{base}/{index}/"),
                    key: secret.public_key(),
                })
                .collect()
        }

        /// The replies of `issuer` to `requests`.
        pub fn issue(&self, issuer: usize, requests: &[Request]) -> Vec<Reply> {
            requests
                .iter()
                .map(|request| {
                    let key = self.secrets[issuer]
                        .with_user(TRANSACTION_NAMESPACE, &request.user())
                        .expect("account key is not low order");
                    self.nodes[issuer]
                        .issue(request, &key)
                        .expect("issuer accepts the request")
                })
                .collect()
        }

        /// Enrolls the accounts of `stream` without a network.
        pub fn enroll(&self, stream: Stream) -> Vec<LocalAccount> {
            let enroller = Enroller::new(Sequential, self.network, self.issuers("unused"));
            let Prepared {
                accounts, requests, ..
            } = enroller
                .prepare(stream, 0..stream.count)
                .expect("issuer keys are valid");
            let replies: Vec<_> = requests
                .iter()
                .enumerate()
                .map(|(issuer, requests)| self.issue(issuer, requests))
                .collect();
            enroller
                .open(stream.proposer, accounts, &requests, &replies)
                .expect("credentials open")
        }
    }

    /// How the test server answers.
    #[derive(Clone, Copy)]
    enum Behavior {
        /// Fails the first call to each issuer, then issues.
        Flaky,
        /// Refuses every call.
        Refuse,
        /// Is never available.
        Down,
        /// Issues, with one byte too many.
        Oversized,
        /// Issues, without declaring the length up front.
        Chunked,
    }

    /// Calls the test server received, and the largest batch among them.
    #[derive(Default)]
    struct Observed {
        calls: AtomicUsize,
        largest: AtomicUsize,
    }

    async fn serve(validators: Arc<Validators>, behavior: Behavior) -> (String, Arc<Observed>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test server binds");
        let address = listener.local_addr().expect("test server has an address");
        let observed = Arc::new(Observed::default());
        let failed: Arc<[AtomicBool]> = (0..VALIDATORS).map(|_| AtomicBool::new(false)).collect();
        let state = observed.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("test server accepts");
                let validators = validators.clone();
                let state = state.clone();
                let failed = failed.clone();
                tokio::spawn(async move {
                    answer(stream, &validators, behavior, &state, &failed).await;
                });
            }
        });
        (format!("http://{address}"), observed)
    }

    async fn answer(
        mut stream: TcpStream,
        validators: &Validators,
        behavior: Behavior,
        observed: &Observed,
        failed: &[AtomicBool],
    ) {
        let (path, body) = read_request(&mut stream).await;
        observed.calls.fetch_add(1, Ordering::SeqCst);
        let issuer: usize = path
            .strip_suffix("/enroll")
            .and_then(|path| path.strip_prefix('/'))
            .and_then(|index| index.parse().ok())
            .expect("path names the issuer");
        let issue = || {
            let requests = Vec::<Request>::decode_cfg(
                Copying(body.as_slice()),
                &(RangeCfg::new(1..=MAX_ENROLL), ()),
            )
            .expect("requests decode");
            observed.largest.fetch_max(requests.len(), Ordering::SeqCst);
            validators.issue(issuer, &requests).encode().to_vec()
        };
        let (status, body) = match behavior {
            Behavior::Refuse => ("400 Bad Request", Vec::new()),
            Behavior::Down => ("503 Service Unavailable", Vec::new()),
            Behavior::Flaky if !failed[issuer].swap(true, Ordering::SeqCst) => {
                ("503 Service Unavailable", Vec::new())
            }
            Behavior::Flaky => ("200 OK", issue()),
            Behavior::Oversized => {
                let mut body = issue();
                body.push(0);
                ("200 OK", body)
            }
            Behavior::Chunked => {
                let body = issue();
                let mut chunked = format!("{:x}\r\n", body.len()).into_bytes();
                chunked.extend_from_slice(&body);
                chunked.extend_from_slice(b"\r\n0\r\n\r\n");
                let head =
                    "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n";
                stream
                    .write_all(head.as_bytes())
                    .await
                    .expect("test server writes");
                stream
                    .write_all(&chunked)
                    .await
                    .expect("test server writes");
                return;
            }
        };
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .expect("test server writes");
        stream.write_all(&body).await.expect("test server writes");
    }

    /// Reads one request, returning its path and body.
    async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
        let mut request = Vec::new();
        let mut buffer = [0; 4096];
        let end = loop {
            let read = stream.read(&mut buffer).await.expect("test server reads");
            assert!(read > 0, "request ended before its headers");
            request.extend_from_slice(&buffer[..read]);
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
        };
        let head = std::str::from_utf8(&request[..end]).expect("headers are UTF-8");
        let path = head
            .split_whitespace()
            .nth(1)
            .expect("request line has a path")
            .to_string();
        let length: usize = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse().ok())
            .expect("request has a content length");
        while request.len() < end + length {
            let read = stream.read(&mut buffer).await.expect("test server reads");
            assert!(read > 0, "request ended before its body");
            request.extend_from_slice(&buffer[..read]);
        }
        (path, request[end..end + length].to_vec())
    }

    #[test]
    fn chunks_cover_every_account_once() {
        assert_eq!(chunks(5, 2).collect::<Vec<_>>(), [0..2, 2..4, 4..5]);
        assert_eq!(chunks(4, 4).collect::<Vec<_>>(), vec![0..4; 1]);
        assert_eq!(chunks(0, 4).count(), 0);
    }

    #[tokio::test]
    async fn enrolls_every_stream_in_order() {
        let validators = Arc::new(Validators::new());
        let (url, observed) = serve(validators.clone(), Behavior::Flaky).await;
        let mut enroller = Enroller::new(Sequential, validators.network, validators.issuers(&url));
        enroller.batch = 2;
        enroller.chunks_in_flight = 2;
        let streams = [
            Stream {
                proposer: Participant::new(3),
                count: 5,
            },
            Stream {
                proposer: Participant::new(49),
                count: 2,
            },
        ];

        let enrolled = enroller
            .enroll(&streams)
            .await
            .expect("enrollment succeeds");

        // One retry per issuer, then one call per issuer per chunk.
        assert_eq!(
            observed.calls.load(Ordering::SeqCst),
            VALIDATORS * (1 + 3 + 1)
        );
        assert_eq!(observed.largest.load(Ordering::SeqCst), 2);
        for (stream, accounts) in streams.iter().zip(&enrolled) {
            assert_eq!(accounts.len(), stream.count as usize);
            for account in accounts {
                assert_eq!(
                    account.sender.as_local_mac().map(|(_, proposer)| proposer),
                    Some(stream.proposer)
                );
            }
            let mut account_keys: Vec<_> = accounts.iter().map(|account| account.address).collect();
            account_keys.sort();
            account_keys.dedup();
            assert_eq!(account_keys.len(), accounts.len());
        }
    }

    #[tokio::test]
    async fn refused_enrollment_fails_explicitly() {
        let validators = Arc::new(Validators::new());
        let (url, _) = serve(validators.clone(), Behavior::Refuse).await;
        let enroller = Enroller::new(Sequential, validators.network, validators.issuers(&url));
        let stream = Stream {
            proposer: Participant::new(0),
            count: 1,
        };

        let error = enroller
            .enroll(&[stream])
            .await
            .err()
            .expect("enrollment fails");
        assert!(matches!(
            error,
            Error::Refused {
                status: StatusCode::BAD_REQUEST,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn replies_of_another_length_fail_explicitly() {
        let validators = Arc::new(Validators::new());
        for behavior in [Behavior::Oversized, Behavior::Chunked] {
            let (url, _) = serve(validators.clone(), behavior).await;
            let enroller = Enroller::new(Sequential, validators.network, validators.issuers(&url));
            let stream = Stream {
                proposer: Participant::new(0),
                count: 2,
            };

            let error = enroller
                .enroll(&[stream])
                .await
                .err()
                .expect("enrollment fails");
            assert!(matches!(
                error,
                Error::Length {
                    expected,
                    ..
                } if expected == 1 + 2 * Reply::SIZE
            ));
        }
    }

    #[tokio::test]
    async fn unavailable_issuers_fail_after_the_deadline() {
        let validators = Arc::new(Validators::new());
        let (url, observed) = serve(validators.clone(), Behavior::Down).await;
        let mut enroller = Enroller::new(Sequential, validators.network, validators.issuers(&url));
        enroller.deadline = Duration::from_millis(200);
        let stream = Stream {
            proposer: Participant::new(0),
            count: 1,
        };

        let error = tokio::time::timeout(Duration::from_secs(10), enroller.enroll(&[stream]))
            .await
            .expect("enrollment gives up")
            .err()
            .expect("enrollment fails");
        assert!(matches!(error, Error::Unavailable { attempts: 1.., .. }));
        assert!(observed.calls.load(Ordering::SeqCst) >= 1);
    }
}
