# WOTS+C and MAC payments on 50 US validators

With rotating leaders at 500 streams of 3,500 accounts, short MAC
applied **406,471 payments/s**, local MAC **389,923** and WOTS+C
**168,476**. Both MAC runs used seven forwarders. The local proposer
screened every payment. All three passed the checks.

With a stable Oregon leader and 300 streams of 1,550 accounts, short MAC
using one coded body applied **899,432 payments/s**. WOTS+C applied
**665,064** and local MAC with one coded body applied **380,184**.
The WOTS+C run passed all checks. Both coded runs exceeded the one-block
post-stop lag limit. The 35.2% observed advantage for short MAC is therefore
a flagged result.

In a [separate experiment](PRESCREEN.md), we moved the local MAC screen
before the measurement window. The tables here retain ordinary online
screening throughout.

The [benchmark procedure](README.md) specifies the builds, machine sizes,
leader presets and sample checks. The rates here come from fresh 180-second
windows on 25 voting hosts in each region, a nonvoting relayer and a load
generator. The [earlier WOTS+C measurements](../../PERFORMANCE.md) used a
different revision. Every comparison below uses the remeasured control.

## Reading the tables

Load is concurrent streams × accounts per stream. Each stream waits for a
terminal result. Min 30 s is the slowest of six adjacent intervals. P99 is
the 99th percentile across blocks of the slowest voter’s application time
minus the header timestamp. This clock starts after proposal execution.
Pre-proposal report collection precedes it. Coded reports follow it.

CPU µs is average validator process CPU time per applied payment. Voter and
leader bytes are total outbound network interface traffic per applied
payment, averaged over all 50 voters and measured at the stable proposer,
respectively. The rotating case combines both roles on each interface.

A drain flag means at least one observer’s finalized height exceeded its
processed height by more than one block ten seconds after load stopped.
Empty blocks continued to finalize. In the coded short and local runs at
300 streams, four and three observers respectively had a gap of two.
Every observer was already beyond the last observed payment by at least
803 and 792 blocks, respectively. These diagnostics leave the flags intact.

## Stable leader

| Load | Payment path | TPS | Min 30 s | P99 ms | CPU µs | Voter B/tx | Leader B/tx | Checks |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 180 × 1,550 | WOTS+C | 672,863 | 667,008 | 409 | 17.69 | 1,497 | 1,467 | drain |
| 180 × 1,550 | Short MAC · direct | 334,365 | 330,249 | 579 | 10.43 | 687 | 5,685 | drain |
| 180 × 1,550 | Short MAC · tuned¹ | 580,788 | 561,039 | 413 | 9.40 | 582 | 1,245 | drain |
| 180 × 1,550 | Short MAC · coded | 639,292 | 617,080 | 456 | 6.94 | 408 | 547 | drain |
| 180 × 1,550 | Local MAC · direct | 276,243 | 264,214 | 417 | 15.42 | 818 | 6,412 | 503s, drain |
| 180 × 1,550 | Local MAC · tuned¹ | 378,207 | 367,727 | 808 | 13.95 | 701 | 1,822 | pass |
| 180 × 1,550 | Local MAC · coded | 370,680 | 364,717 | 463 | 11.66 | 524 | 1,135 | drain |
| 180 × 1,550 | Local MAC · wider | 443,573 | 432,158 | 374 | 12.37 | 593 | 1,716 | drain |

| Load | Payment path | TPS | Min 30 s | P99 ms | CPU µs | Voter B/tx | Leader B/tx | Checks |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 300 × 1,550 | WOTS+C | 665,064 | 661,879 | 368 | 17.61 | 1,485 | 1,478 | pass |
| 300 × 1,550 | Short MAC · tuned | 816,115 | 809,482 | 354 | 7.29 | 454 | 1,133 | drain |
| 300 × 1,550 | Short MAC · coded | 899,432 | 886,488 | 463 | 5.15 | 296 | 438 | drain |
| 300 × 1,550 | Local MAC · tuned | 374,806 | 369,483 | 512 | 13.92 | 695 | 1,819 | drain |
| 300 × 1,550 | Local MAC · coded | 380,184 | 375,908 | 514 | 11.69 | 527 | 1,142 | drain |

| Load | Payment path | TPS | Min 30 s | P99 ms | CPU µs | Voter B/tx | Leader B/tx | Checks |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 90 × 3,100 | Short MAC · tuned¹ | 559,377 | 531,152 | 751 | 9.41 | 578 | 1,230 | pass |
| 90 × 3,100 | Local MAC · tuned¹ | 380,956 | 377,322 | 381 | 13.24 | 650 | 1,774 | drain |

The independent 180-stream WOTS+C repeat reached 674,325 TPS and had a
drain flag. When streams increased to 300, the WOTS+C control filled
94.1% of the 8,000,000-byte cap. Short MAC with one coded body averaged
43.7% full. It delivered 10.2% more payments per second than the tuned
relays at that load and cut leader egress by 61.4%. Slowest-voter P99
increased from 354 to 463 ms.

For local MAC, switching from tuned relays to one coded body cut leader
egress by 37.2% and increased throughput by only 1.4%. At 300 streams the local and short coded report
rounds averaged 56 and 53 ms. Time from HTTP body receipt to pool admission
averaged 913 and 39 ms. A lower network cost left most of the local
admission work unchanged.

## Local admission

| Load | Distribution | Auth batches | Auth / screen ms | Commits / batches | Sync / reply ms | Slot wait ms | Proposer cores | Lag |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 180 × 1,550 | tuned¹ | 41,828 | 20.93 / 16.91 | 16,730 / 41,825 | 8.47 / 13.78 | 275.0 | 16.66 | 4 / 1 |
| 90 × 3,100 | tuned¹ | 21,078 | 42.09 / 34.20 | 10,358 / 21,081 | 8.78 / 14.42 | 254.0 | 15.99 | 6 / 2 |
| 180 × 1,550 | wider | 49,021 | 28.12 / 24.01 | 15,088 / 49,024 | 8.47 / 14.83 | 127.9 | 18.48 | 5 / 2 |
| 300 × 1,550 | tuned | 41,454 | 21.20 / 17.21 | 16,735 / 41,451 | 8.48 / 13.85 | 813.3 | 16.50 | 5 / 2 |
| 180 × 1,550 | coded | 41,003 | 21.42 / 17.61 | 17,095 / 41,007 | 8.31 / 13.92 | 398.0 | 15.15 | 8 / 2 |
| 300 × 1,550 | coded | 42,070 | 20.89 / 17.04 | 17,102 / 42,067 | 8.35 / 14.03 | 867.0 | 15.85 | 4 / 2 |

Counts are per window. Timings are means. Authentication includes screening.
Sync is the journal sync time per group. Reply measures the wait for the
durable decision after authentication. Slot wait occurs before screening.
The lag pair gives the largest sampled processing gap during the window and
the largest local gap ten seconds after stopping. Counts can differ by a
few batches at the window boundaries.

At fixed outstanding work, changing the tuned workload from 180 × 1,550
to 90 × 3,100 reduced the journal writer’s measured duty from 88% to 60%.
Screening time per batch doubled and throughput increased 0.7%. For coded
local MAC, raising streams from 180 to 300 raised the wait for a slot
from 398 to 867 ms. Both averaged 4.88 active authentication jobs against
five permits, estimated as count times mean duration divided by window
length. The timing includes dispatch and wakeup.

At 180 streams the wider admission test increased both ingress permits
(5 to 8) and writer slots (8 to 16). The ingress pool still had 20 threads
and the writer still grouped at most eight batches. Applied throughput rose
17.3%, from 378,207 to 443,573 TPS. Mean slot wait fell from 275 to 128 ms,
and HTTP body receipt to pool admission fell from 425 to 317 ms. Groups
grew from 2.50 to 3.25 batches per sync while mean sync time stayed at
8.47 ms. This comparison measures both settings together. The wider run
had two observers two blocks behind at the drain check. The branch keeps
the original default of eight writer slots.

The 300-stream coded local proposer used 15.85 process CPU cores, or
41.7 µs/payment, against 7.7 µs/payment for coded short MAC. Its busiest
16 logical CPUs averaged 69.5% busy and the remaining 48 averaged 9.9%.
The samples show concentrated work with substantial host headroom.
The experiment collected host CPU ticks and process totals. It could not
establish worker affinity or overlap between pools.

The direct local reference encountered 1,389 HTTP 503 responses. Two
15-second intervals that crossed large map growth thresholds accounted
for 636. Non-sync admission time increased while mean sync time stayed
near 8.1 ms. The original build lacks the counters needed to identify
the cause of each refusal. Later builds shard that map and wait for a
bounded writer slot before CPU work. All measured tuned and coded stable
local runs had zero 503s.

## Rotating leader

| Load | Payment path | TPS | Min 30 s | P99 ms | CPU µs | Voter B/tx | Checks |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| 200 × 1,550 | WOTS+C | 123,202 | 122,923 | 132 | 20.84 | 1,513 | pass |
| 200 × 1,550 | Short MAC · direct | 133,037 | 132,709 | 127 | 9.82 | 652 | pass |
| 200 × 1,550 | Local MAC · direct | 127,313 | 126,747 | 131 | 13.34 | 663 | pass |
| 500 × 3,500 | WOTS+C | 168,476 | 165,937 | 209 | 17.64 | 1,372 | pass |
| 500 × 3,500 | Short MAC · tuned | 406,471 | 405,375 | 175 | 6.83 | 405 | pass |
| 500 × 3,500 | Local MAC · tuned | 389,923 | 388,522 | 177 | 9.40 | 415 | pass |

At 200 streams, each leader has four streams. All paths included about
6,510 payments per block, so this comparison mainly reflects the rate
of successive proposals at the offered load. The 200-stream MAC rows use
direct pre-proposal collection.

At 500 streams each proposer has ten batches per turn. WOTS+C filled 94.6%
of the block budget with 18,368 payments per block. The two relayed MAC
paths filled 41.1% with about 36,750 payments per block. All three runs
passed the drain check. Local MAC achieved 2.31 times the WOTS+C rate,
and short MAC achieved 2.41 times that rate. Short and local MAC averaged
117 and 205 ms from request receipt to pool admission, then 4,356 and
4,446 ms until the applied block report. At 10.6 to 11.1 blocks per second,
each proposer waits about 4.5 to 4.7 seconds for another turn. The two
loads also differ in batch size and MAC distribution, so these results
cannot isolate the effect of increasing the stream count alone.

## Provenance and limits

* WOTS+C uses `95feeac`. Direct MAC uses `28f63ab`, with deployed logic
  equivalent to `19038d7`. Tuned relays use `878db36`, including seven
  forwarders, proposer-side reuse of checked approvals, local CPU
  improvements, sharded admission pins and queueing. They still distribute
  the payment separately during consensus.
* ¹ The four marked tuned runs used `878db36` with
  `crates/auth/src/approval.rs` from `c490f52` because a shared build
  directory retained that compilation. Rebuilding the exact combination
  reproduced the validator, deployer and spammer byte for byte. Its coded
  APIs were inactive. Subsequent builds force fresh timestamps and serialize
  access to a shared target.
* Coded measurements use `c490f52`. The same erasure-coded body supplies
  both approvals and consensus. The private columns go directly to their
  recipients. The counters show no fallback to pre-proposal transmission
  in the measured windows. Later recovery, sparse-report, per-mode fallback
  and CPU changes are outside these measurements.
* All three paths require 34 Simplex votes. Both MAC paths additionally
  require 41 authenticated reports and assume at most nine faulty voters.
  The WOTS+C control tolerates 16. MAC enrollment uses X25519.
* All 51 observers agreed on 163,209 measured
  blocks across 22 windows. Those blocks carried
  1,763,044,569 payments. Changing the window
  anchor from the first Virginia voter to the median voter timestamp
  changed throughput by at most 0.036%.
* Each run starts from a fresh chain. In the 300-stream coded local window,
  proposer resident memory rose 9.4 GB. First decisions remain indexed
  while the deployment keys are in use. Three-minute windows cannot establish
  indefinite memory stability or long-run capacity.
