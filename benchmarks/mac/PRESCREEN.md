# Isolating the local MAC proposer screen

A stable leader applied **380,184 payments/s** with ordinary screening
and **644,643** when it screened the exact workload in advance. Both
windows exceeded the one-block drain limit. The 69.6% increase measures
the effect of moving work outside the timed interval, including the
change in batching. The matched WOTS+C run reached 665,064 payments/s
and passed its checks.

With rotating leaders, the difference was 0.28% across two passing
windows. Online screening reached **221,044 payments/s** and the prepared
workload reached **220,415**. The earlier seven-forwarder local MAC run
reached 389,923, and WOTS+C reached 168,476.

## Scope

The paired runs use the single coded body at `c490f52`, the same
50-voter hardware configuration, the 8,000,000-byte block budget and the
[measurement procedure](README.md). The original stable control appears
in the [22-window sweep](RESULTS.md). The rotating control here uses
one coded body. The sweep's 500-stream rotating local MAC result used
seven forwarders and a separate proposal.

An isolated benchmark build enrolled the real wallets and ran the
proposer's ordinary screen on every ordered submission at height zero.
Each proposer saved all decisions, including refusals, under a digest of
the complete request body. Authenticated setup requests and receipts
bound each batch to its proposer and network. A final authenticated
manifest locked the complete set. The client could not set a decision.
The build rejected missing, changed or newly added batches after locking.
There is no production option that skips screening.

After the mesh and manifests were ready, consensus started. The same
wallet process regenerated the original payments, nonces and jitter and
sent the full local MAC payloads through the relayer. Each proposer
rechecked every channel MAC before using its stored decisions. The
ordinary admission journal, durable first scores, private columns,
41 signed reports, block execution and finalization all remained on the
timed path. Timing started after confirmed progress and a further 30 s
of warmup. Each observation covers 180 s. The stable workload uses
300 streams of 1,550 wallets. The rotating workload uses 500 streams
of 3,500 wallets.

## Results

| Schedule | Screen | Applied TPS | Min 30 s | P99 ms | Voter B/tx | Leader B/tx | Checks |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Stable | Online | 380,184 | 375,908 | 514 | 527 | 1,142 | drain |
| Stable | Prepared | 644,643 | 615,753 | 651 | 332 | 1,032 | drain |
| Rotating | Online | 221,044 | 220,342 | 302 | 310 | — | pass |
| Rotating | Prepared | 220,415 | 219,145 | 303 | 310 | — | pass |

Rates use applied payments. Min 30 s is the slowest of six consecutive
half-minute intervals. P99 uses the slowest voter's header-to-application
latency for each block, then takes the 99th percentile. Voter bytes
are mean outbound NIC bytes per applied payment across 50 voters.
Leader bytes use the stable proposer's own interface. A rotating
interface combines proposer and follower traffic.

## Stable leader

At 300 streams of 1,550 accounts, removing the online screen cut mean
authentication time per batch from 20.89 to 3.96 ms. Total authentication
timer duration divided by elapsed time fell from 4.88 to 1.57 concurrent
jobs against five permits. The timer includes task dispatch and wakeup.
Proposer CPU fell from 15.85 to 8.53 cores, or 41.7 to 13.2 CPU µs per
payment. The constrained authentication stage limited throughput even
with spare CPU on the 64-vCPU machine.

| Measurement | Ordinary | Prepared |
| --- | ---: | ---: |
| Mean wait for a writer slot | 867.05 ms | 36.70 ms |
| Mean journal sync | 8.35 ms | 8.66 ms |
| Batches per group commit | 2.46 | 5.85 |
| Mean request to pool | 913.48 ms | 76.97 ms |
| Mean pool to applied report | 278.64 ms | 529.30 ms |
| Payments per nonempty block | 7,243 | 45,080 |
| Mean application verification | 18.49 ms | 90.02 ms |
| Mean coded quorum | 56.03 ms | 114.57 ms |

Larger blocks amortized the report traffic. They also took longer to
verify. The slowest pre-screened interval delivered 562,133 payments/s
over 15 s as the admission index grew past 117,440,512 entries. Mean
writer-slot wait reached 150.2 ms while mean journal sync stayed at
8.67 ms. The timing is consistent with table growth. There is no
separate resize timer.

At the ten-second drain check, three observers in the ordinary run and
five in the prepared run trailed their finalized heights by two blocks.
Every observer had progressed at least 792 and 785 blocks beyond the
last observed nonempty block, respectively. Empty blocks continued
to finalize. Both flags stand. Proposer resident memory increased
9.4 GB and 20.2 GB during the respective windows. The tests do not
establish indefinite capacity while first decisions remain indexed.

## Rotating leaders

With rotating leaders, the online screen took 27.2 ms per batch. Preparing
it cut request-to-pool time from 66.3 to 27.0 ms. Both runs still waited
about 8.2 seconds from pool admission to application, nearly a full
rotation. The two rates differ by just 0.28% in a single pair of windows.
There is no clear throughput gain. Each block carried about 36,740
payments. The coded protocol averaged one approval round in flight, with 68
ms to collect reports before followers could notarize. The earlier
seven-forwarder run collected reports before proposal, while other leaders
could still be taking their turns. It carried about the same payments per
block at 94 ms per block, versus 166–167 ms here. The coded path cut
average outbound traffic from 415 to 310 bytes per voter per payment. These
builds differ in more than routing, so the timing comparison is diagnostic.

## Preparation and reproducibility

The stable proposer screened 343,713,104 payments in 211,200 batches in
213.0 s after 22.0 s of enrollment. Preparation added 314.5 GB of request
payload. The rotating proposers screened 205,810,142 payments in 56,000
batches in 101.7 s after 68.5 s of enrollment and received 188.3 GB. These
figures include unused prepared batches.

The timed windows recorded 71,435 stable and 10,790 rotating batch hits,
zero misses and no fallback to separate payment dissemination. Lookups and
application can fall on opposite sides of the time boundary. All 51
observers agreed on the measured blocks. No case recorded HTTP 503s, drops,
filtering or submission errors.

The first rotating attempt ended during warmup when a generator worker
overflowed its stack. It contributed no throughput sample. Both rotating
cases used fresh material and `RUST_MIN_STACK=134217728` for the
generator only on the recovery fleet. The validator settings and the
generator's 88-worker concurrency stayed fixed.

The isolated overlay was applied after `measurement.patch` and
`peering.patch`. Its SHA-256 is
`8e8ae61aa4e4e63cbb0fe105d835880e3af92b808ae3d7d8d2b203e9520d4d24`.
Its preparation service and ephemeral keys belong only on an isolated
benchmark network. The ordinary application and deployment binaries
on this branch contain no such service.
