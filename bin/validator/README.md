# `constantinople-validator`

Validator binary for the constantinople blockchain.

The validator runs every component on Commonware's io_uring runtime, which
requires Linux 7.0 or newer: consensus, networking, storage, the mempool and
relayer HTTP servers, the metrics server and the indexer's Store clients. It
creates no tokio runtime. The YAML `worker_threads` setting sizes the
runtime's worker pool. Indexer capture, payload decoding and upload
preparation run on the indexer's own Rayon pool
(`indexer.publisher_rayon_threads`, at least 2).

Size `worker_threads` for the HTTP and Store work that now shares the runtime
workers with consensus, networking and storage. On an indexer secondary, Store
request encoding, zstd compression of upload batches and TLS for an `https`
Store run on those workers. Relayers and primaries serve HTTP on them. Raise
`worker_threads` (`--indexer-worker-threads` in the deployer) if an indexer
secondary falls behind on uploads while its Rayon pool is idle.

The mempool and relayer HTTP servers accept at most 1024 connections each,
close connections idle for 15 s, and answer `408` to a request that takes
more than 120 s, including a blocking submission still waiting for its batch.
Request bodies held at once are bounded by a byte budget (the larger of
256 MiB and four maximum-size requests); a `POST` that does not fit is
answered `503` before its body is read. A panic while handling one request
answers `500` and leaves the server running. Relayer leader URLs must be
`http` or `https`; `https` leaders are verified against the platform's trust
store.

The YAML `max_propose_bytes` setting limits the complete encoded block, including
framing. It defaults to 8 MiB and must not exceed the shared 16 MiB consensus cap.
Startup also rejects budgets too small for an empty block with the largest
supported header. The validator derives a signed-transaction byte budget by
reserving encoding overhead. Mempool selection, submission admission, and relayer
admission use that derived budget.

At least four DKG participants are required. The encoded block cap is independent
of participant count. Shard decoding derives its raw shard limit from the shared
cap and agreed participant count, so a smaller local proposal budget still
permits receiving valid peer blocks. Network messages remain capped at 32 MiB.
