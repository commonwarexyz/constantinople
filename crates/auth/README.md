# `constantinople-auth`

This experiment adds short tags and local admission to the WOTS+C transfer
stack. Both modes use 50 primaries and tolerate up to nine faults. The
client submits a homogeneous batch to one proposer. The signed reports
form an [`approval::Certificate`] with exactly 41 distinct signers in
increasing roster order. Each voter alone receives its private column.

## Pre-proposal reports

These reports are separate from Simplex votes. Each report uses an independent
FN-DSA-512 key and binds the deployment, proposer, mode, original batch length,
ordered transaction digests and signer ordinal. The proposer may collect reports
ahead of its turn. The application checks that the elected leader matches the
certificate, reconstructs the exact input order after filtering, and verifies
every retained transaction against the certificate in the same block. This
adds a round before proposal and lets a stable leader keep building blocks
while previous ones certify. Seven primaries each forward the common
transaction list to six others. A retry sends the full request directly.
The consensus block carries a second copy of the surviving transactions
and a certificate for every retained batch.

## Single coded distribution

Generate a fresh deployment with `--coded-macs` and at least one MAC mode.
All participants must use the same roster, report keys, enabled modes and
voting namespace. Never move a signing tree between deployments. The
ordinary candidate verifier rejects bare MAC payments.

In this mode admission attaches private fields to the in-memory rows. The
proposer runs ordinary transfer selection first and erasure-codes the
resulting block once. It sends each voter only that voter's fields for
the surviving rows. Each voter reconstructs the full proposal, checks the
leader and local designations, and computes one report per nonempty MAC
mode in body order. The signed subject also binds the full coding
commitment, including the round, parent and ordered body. A voter
multicasts its report after the local decision is durable. The block
contains neither private fields nor these reports.

The leader can send its own proposal vote immediately. A follower's
Notarize vote requires the assigned shard and a verified quorum approving
every MAC position. Missing data leaves the decision pending. A
notarization contains 34 votes and at least 24 honest follower checks
after allowing nine faulty validators and one self-proposal. Certification
therefore needs no volatile report cache. It keeps Marshal's ordinary
execution, parent and durable availability checks. The already-certified
boundary re-proposal follows Marshal's own boundary test. Speculative
work in a stable term is limited to authenticated proposals extending
the voter's current verification window.

Voters request missing reports from their signers and missing private
columns from the proposer. A bounded cache serves only the requester's
column. A canceled wait leaves the journal writer running. A delayed
prefetch can be retried when the voter reaches that view. Local reports
use a sparse list of positions and scores when that is smaller than a
dense vector. Only the coded report decoder accepts this representation.

A bad client tag can cost a proposal its view. When 41 verified reports
reject a row in its own proposal, the proposer switches that MAC mode to
pre-proposal reports for the lifetime of its process. A timeout or
nullification alone leaves the mode unchanged. A proposal takes one
snapshot for all pool refills. Peers check each mode independently of
their own setting. For a given mode, all rows must carry complete
detached evidence as a group or all must pass the coded vote gate.

Use a fresh signing schedule for the coded consensus namespace. Light
clients pin the same domain alongside the trusted genesis checkpoint and
keep it through every epoch transition. The checkpoint alone does not
identify the domain.

A finalized block authenticates the header, including the account state and
ordered transaction history roots. As with WOTS+C, replay can trust finality
for authorization and reconstruct the effects without consulting any voter.
The header digest omits detached proof bytes. Replay recomputes state and
ordered history commitments independently of the approval format. As in
the base stack, loss of a body before certification can cost a view.

## Short tags

The original mode uses the tag and approval rules from “Short Signature-Free
Transactions in Byzantine Consensus” (Sections 3 and 4). A client derives a key
with each validator and sends the proposer one tag per voter. A voter checks
its own tag and reports one bit per transaction. A transaction needs `2f + 1`
approvals (19 at this committee size). The report of a voter that has already
rejected a digest remains negative across restarts.

| Paper | Here |
| --- | --- |
| `K_{u,i}` | [`SharedKey`], from X25519 between a user and a validator |
| `Tag_K(k, tr)` | [`TagKey::tag`] |
| authenticator, column | [`Tags`] |
| submission | [`Submission`] |
| report | [`Report`] |
| status given authenticated reports | [`status`] |
| `Chk` | [`Verdicts`] |
| `t` | [`tag_bits`] |

## Local admission

The ordinary [`local`] profile lets the proposer check the upload before
spending block space on it. It requires 50 primaries with at most 9 faulty.
The account address binds its X25519 key to a designated proposer ordinal.
The proposer can still censor that account. Only the designated proposer can
carry its transactions when it leads a consensus round.

### Setup

One trusted setup generates an independent 32-byte root for each ordered
issuer–proposer pair and a private mask root per issuer. The proposer needs
no per-account package from the issuer. Each issuer derives its credential
from the roots, the fixed roster, the account and the proposer. It returns
the same credential on re-enrollment. The wallet stores 672 bytes per issuer,
33,600 bytes in total. Signing needs no counter, refill or validator round
trip. The transaction nonce still follows the application rules.

For one issuer, let `A` be 20 words of 32 bytes, `s` a 20-bit selector and
`b` the issuer's private per-account mask. The pair root gives both parties
`(A, s)`. The wallet gets `(C, b)`, where `C[k] = A[k] XOR (s[k] * b)`.
In the ideal independent expansion model, knowing the credential reveals
nothing about `s`.

### Screening and voting

At each of 32 positions, the wallet hashes two inputs to three bits each.
The raw words are `G[j] C` and `G[j] C XOR b`. The hash also binds the
network, account, proposer, full transaction, issuer, position and branch.
The proposer knows the raw word `G[j] A` for branch `(G s)[j]`. The wallet
sends `X = u0 XOR u1` and `Y = W u0`, where `u0` and `u1` contain the
branch outputs. Each issuer costs 12 bytes for X and 4 for Y, or 800 bytes
per upload before the ingress MAC and envelope.

The proposer reconstructs the claimed `u0` from X and its known branches.
It checks Y for every issuer, tolerates up to nine disagreements and forwards
the exact X fields. Voters recompute X. For error `e` in a field the score
is `max(0, 19 - rank(T))`, where the binary map `T(s) = W (e AND spread(G s))`
repeats the branch choices across three bit planes. Rank is computed once
over the full 20-bit domain. For a fixed altered upload the checksum equation
is either inconsistent or holds on a fraction `2^(-rank(T))` of selectors.
This ties the score penalty to the proposer's detection probability.

[`mixed_status`] sums the first 41 authenticated reports in signer order.
A local entry needs at least 226 points. A wrong-length report contributes
zero and keeps its slot. Short-tag entries use the original approval count.
Binary reports keep their old encoding, including a single byte when all
entries are perfect. Partial scores use five bits per tagged transaction.

### State and trust boundary

- Authenticate each complete batch before screening. Reveal only the aggregate
  verdict. Speculative checks run uniformly on every row. The serialized
  [`local::store::AdmissionLog`] consumes a check only for a fresh digest of
  an active account. It pins a successful envelope commitment or permanently
  retires the account on the first failed check, before releasing the verdict.
  An identical retry keeps its original grant even after retirement. A
  conflicting envelope is denied without changing that grant.
  A grant covers admission only. After a proposer restart the in-memory batch
  status may be gone. A replay can then pass admission and get a new outcome
  because the original transfer already consumed its nonce.
  The balance change still happens just once.
- Score only fields from the authenticated, designated proposer. Persist the
  first score, including a perfect score, before publishing the report.
  Later requests and restarts reuse it. A finalized replay needs no new
  local evaluation.
- Keep the primary's keys and both journals together. Losing or rolling back a
  journal while reusing its keys can give a second decision. The journals and
  in-memory indexes grow with distinct submissions or scores. There is no
  pruning or automatic detection of a wiped data directory.
- The experiment uses X25519 channels, XChaCha20-Poly1305 enrollment and
  BLAKE3 on related inputs. Its analysis assumes ideal domain-separated
  functions, a fixed roster, protected setup, and no leakage of individual
  checksum results. The implementation has no post-quantum or side-channel
  security claim. A retired account has no key-rotation or balance-recovery
  mechanism in this prototype.
