# Account proof verifier

This crate verifies native Commonware current/unordered account proofs against an independently
certified root and operation count. It uses Constantinople's fixed account key and value types,
MMR, BLAKE3, and 32-byte bitmap chunks. The unordered account database carries no key spans, so
only present accounts can be authenticated. Absence has no proof.

`verify_current_account_lookup(proof, root, key, expected_tip, encoded_operation)` takes the
account's encoded active update. `expected_tip` is the certified state range's exclusive end minus
one. The function returns the verified account value and its update location.

The `wasm` feature exports the same function through wasm-bindgen. Its result is
`{location: bigint, key: Uint8Array, value: Uint8Array}`. Failures throw. Both the input tip and
returned location use JavaScript `bigint`. The generated web module has a default asynchronous
initializer.

The native tests generate proofs from real current/unordered databases and cover inclusion,
later updates, bitmap chunks, wrong roots, wrong boundaries, altered keys and values, truncation,
trailing data, oversized inputs, and excessive digest counts.

Run native tests through `just test -p constantinople-account-proof`. Web output targets
`wasm32-unknown-unknown` with `--features wasm` and uses wasm-bindgen 0.2.126 with
`--target web --out-name constantinople_account_proof`.

The same module verifies WOTS+C finalizations, authenticated ancestor headers
and signed transfers. The browser passes a 44-byte checkpoint containing the
epoch number, super root and voter count. A verified boundary header returns
the next checkpoint.

A checkpoint does not name its voting domain. `verify_finalization` keeps the
default consensus domain. A coded MAC deployment opts in with
`finality::verify_finalization_in(Domain::CodedMacs, ..)` or the
`verify_coded_mac_finalization` export, pinned by the client's own
configuration next to its genesis checkpoint and used for every handoff. Each
domain rejects the other's certificates. Do not take the domain from the
network or retry a rejected proof in the other domain.

The wallet export signs a reserved slot only after the browser has durably
advanced its counter.
