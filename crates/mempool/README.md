# `constantinople-mempool`

Transaction sourcing for Constantinople validators.

The webserver mempool keeps separate foreground and background queues. Background
traffic can fill the pool up to its configured limit minus one maximum proposal.
That reservation lets interactive submissions enter under sustained background
load. Queued foreground transactions consume the reservation. The pool limit
must exceed the proposal limit so background submissions have capacity.
Proposals take foreground transactions first, then fill remaining space
from the background queue. Each queue preserves arrival order.

| Endpoint | Queue | Response |
| --- | --- | --- |
| `POST /transactions` | Foreground | Waits for a terminal transaction status. |
| `POST /transactions/background` | Background | Waits for a terminal transaction status. Answers 503 while the queue has no room for the batch. |
| `POST /transactions/ingest` | Foreground | Returns after admission. |
| `POST /submissions` | Foreground | Waits for a terminal MAC batch status. |
| `POST /submissions/background` | Background | Returns a terminal MAC batch status or 503 under pressure. |
| `POST /enroll` | Separate | Issues encrypted local credentials on each primary. |

The relayer sends normal user submissions to the foreground endpoint and pinned
spammer batches to the background endpoint.

The MAC endpoints require a provisioned deployment. Each batch has one
proposer and one MAC mode. The validator checks every ingress MAC before
screening any local fields. A single writer combines waiting batches into
one durable append while preserving their order and individual replies.
A disconnected client cannot cancel an admission that has been screened.
The actor queues rows only after a quorum approves the ordered batch.
Retry the exact same envelope on 503. If the pinned stable leader changes,
the relayer returns 409 and the client must stop using that assignment.
