# `constantinople-primitives`

Core types for the `constantinople` blockchain.

Accounts encode a balance, nonce base, nonce bitmap, and transaction count as
four big-endian `u64` values. The count starts at zero and advances
once for every accepted transaction involving the account, including self-transfers.

`TransactionHistoryEntry<D>` encodes a sealed message digest followed by the
sender and recipient's zero-based history indices, each a big-endian `u64`.
For BLAKE3 the value is 48 bytes. A self-transfer carries the same index in
both fields. The account count authenticates the length of its history.
The indexed entries bind its successive transactions to that length.

## Wallet authorization

The 32-byte address is the first BLAKE3 root. Each generation commits to a
tree of up to eight independent payment keys and one maintenance key.

```text
root 0                                      root 1
  +-- slot 0   key 0 --> key 8 --> key 16     +-- slot 0   key 0 --> ...
  +-- slot 1   key 1 --> key 9                +-- slot 1   key 1 --> ...
  |           ...                             |           ...
  +-- reset --------------------------------> +-- reset
```

Every payment commits to the next key in its slot. The first payment opens
the initial key against the generation root. Later payments open against the
slot commitment in account state. A separate WOTS+C maintenance signature
replaces the entire generation. A reset is a zero-value self transaction
with nonce zero. It counts once in history and preserves the payment nonce
and balance. Transactions signed under the retired generation cannot settle.

The 392-byte account stores the four counters above, a generation number and
root, and eight pairs of step number and key commitment. Numbers occupy
eight bytes and commitments occupy 32. In generation zero, the address
supplies the root. A zero step takes its initial key from the tree.

The 161-byte transaction body is signed under the transfer namespace with
WOTS+C over its BLAKE3 digest. The maintenance position is `u64::MAX`.

```text
sender  recipient  amount  nonce  generation  position  current  next
33      32         8       8      8           8         32       32    bytes
```

The sender includes the scheme byte `02`. A 16-byte label, a 528-byte
signature and a length-prefixed Merkle path follow the body. An ordinary
payment after first use is 706 bytes. An eight-slot initial opening carries
four extra BLAKE3 digests, for 834 bytes.
