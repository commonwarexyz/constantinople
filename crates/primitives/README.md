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

The first byte identifies the operation. The integers that follow it use
canonical unsigned varints. Together they determine the full frame size,
so a block reader can skip a signature without decoding it.

```text
tag   operation         integers                    after sender, label and current key
00    payment           generation, position, amount successor, recipient
01    opening payment   slot, amount                 successor, opening, recipient
02    reset             generation                   replacement keys
03    initial reset     none                         replacement keys, payment digest
```

Each address is 32 bytes. The label and each key are 16 bytes. An opening
takes 128 bytes, the replacement keys take 160 and the payment digest takes
32. The two initial forms imply generation zero. A reset has an implicit
zero amount and names its sender as the recipient.

WOTS+C W512 signs the BLAKE3 digest of the entire message, including the
tag, under `constantinople-tx/v5`. The payment position is the signature
counter. The signature includes the salt and takes 240 bytes.

```text
                                  message bytes   signed bytes
payment                               116..138       356..378
opening payment                       243..252       483..492
reset                                 226..235       466..475
initial reset                              257            497

block body    count | signed transaction | signed transaction | ...
```
