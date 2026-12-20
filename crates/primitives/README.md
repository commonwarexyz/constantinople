# `constantinople-primitives`

## Account state

An account stores its balance, the length of its authenticated history and its
wallet's signing state. Integers are big-endian.

```text
offset    bytes   field
  0          8    balance
  8          8    transaction count
 16          8    generation
 24         16    WOTS+C label
 40         16    recovery public key
 56        160    eight slots, each a 4-byte step and a 16-byte public key
216               end
```

Each accepted transaction increments the count once per distinct participant.
`TransactionHistoryEntry<D>` stores the message digest and both zero-based
history indices as `u64` values. A self-transfer or reset uses the same index
twice. With BLAKE3, an entry takes 48 bytes.

## Wallet authorization

A wallet's permanent 32-byte address commits to its initial label, recovery
key and the digest of its eight ordered payment keys. Each slot has its own
chain of one-time keys. A payment at step `s` in slot `i` signs the successor
key for step `s + 1` in that slot.

```text
position = 8 * step + slot

                 slot 0    slot 1    slot 2
initial             P0        P1        P2
pay with P2         P0        P1       P10
pay with P0         P8        P1       P10
pay with P8        P16        P1       P10
```

All eight initial payments can be signed before any settle. Each carries
the initial array with the recovery key in place of its own public key.
The verifier restores that key from the signed message and checks the
address. The first accepted payment installs the array. A later opening
must match the installed key and advances only its own slot.

Settlement checks the generation, label, step and current key. A replay
cannot advance an already spent position. At step `4294967295` the slot
is exhausted. Other slots remain usable.

The recovery key signs one deterministic reset per generation at counter
`u64::MAX`. The reset increments the generation, installs a fresh label,
recovery key and eight payment keys, and leaves the balance and address
unchanged. In generation zero it also supplies the initial payment digest
so recovery works even before the first payment. A reset retires every
outstanding payment in that generation. The last generation cannot reset.

## Transaction encoding

### WOTS+C

The sender is the scheme byte `03` followed by the permanent address.
WOTS+C W256 signs the BLAKE3 digest of the entire message under
`constantinople-tx/v3`. The payment position is the signature counter.
A reset has an implicit zero amount and names its sender as the recipient.

```text
common    sender 33 | generation 8 | reset flag 1 | label 16 | current key 16
payment   position 8 | successor 16 | [opening 128] | recipient 32 | amount 8
reset     new label 16 | recovery key 16 | payment keys 128 | [payment digest 32]

                                    message   signature   signed   in block
generation 0, first use of a slot       266         272      538        540
all other payments                      138         272      410        412
generation 0 reset                      266         272      538        540
later reset                             234         272      506        508
```

The flag, generation and position determine the length. The block adds
a two-byte length prefix to each signed transaction.

### MAC payments

An enabled deployment admits two more sender encodings. A short-tag sender
uses scheme byte `02`. A local sender uses `80` through `b1` for its designated
proposer ordinal 0 through 49. Both are followed by a 32-byte X25519 public
key. A domain-separated BLAKE3 hash of this whole sender is the account
address. Reusing a channel key in another mode or at another designated
proposer therefore gives a different address.

The payment is 81 bytes. It contains the sender, a 32-byte recipient address,
an eight-byte positive value and an eight-byte nonce. Its usual block frame
is 82 bytes. A MAC account uses a 64-position nonce window in the same
216-byte account value. Receiving a credit leaves the authorization state
uninitialized. The first accepted debit selects the authorization method.

When a batch is filtered, the first surviving frame carries the original
count, the omitted positions and their message digests, and the detached
committee certificate. Each omitted position costs 34 bytes. A certificate
with 41 all-approval reports costs 27,389 bytes, plus the four-byte proof
header and the frame prefix expansion. The verifier reconstructs the original
ordered digests for each certificate and checks that every surviving position
is approved. A block can mix WOTS+C and multiple certified groups. A digest
can survive only once. The block limit includes every proof byte.
