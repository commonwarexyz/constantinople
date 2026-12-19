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

The first payment authenticates a 16-byte label shared by all slots in its
generation. Each later payment proves that it used the current public key at
that label and position. The account stores the label once. A reset clears it
along with every slot. In generation zero, the address supplies the root.

```text
account (280 bytes)
  balance, nonce base, nonce bitmap, history count   4 x 8
  generation, root, label                          8 + 32 + 16
  eight slots, each with a step and public key      8 x (8 + 16)
```

The 161-byte transaction body is signed under the transfer namespace with
WOTS+C over its BLAKE3 digest. The maintenance position is `u64::MAX`.

```text
sender  recipient  amount  nonce  generation  position  current  next
33      32         8       8      8           8         32       32    bytes
```

The sender includes the scheme byte `02`. Each payment names its successor
as a label and a 16-byte WOTS+C public key. On first use, `current` is the
generation root. It then holds the previous payment's `next` for this slot.
A reset names two roots and carries the maintenance label with its signature.

```text
                         body   label   W256 signature   path    signed   in block
first use, eight slots    161       0              272    129       562        564
later payment             161       0              272      1       434        436
reset                     161      16              272     33       482        484
```

The path length takes one byte. Each sibling is a 32-byte BLAKE3 digest.
The block adds a two-byte length prefix to each signed transaction.
