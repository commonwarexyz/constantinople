# `constantinople-primitives`

Core types for the `constantinople` blockchain.

Accounts encode a balance, nonce base, nonce bitmap, and transaction count as
four big-endian `u64` values (32 bytes). The count starts at zero and advances
once for every accepted transaction involving the account, including self-transfers.

`TransactionHistoryEntry<D>` encodes a sealed message digest followed by the
sender and recipient's zero-based history indices, each a big-endian `u64`.
For BLAKE3 the value is 48 bytes. A self-transfer carries the same index in
both fields. The account count authenticates the length of its history.
The indexed entries bind its successive transactions to that length.

A wallet address is a 32-byte BLAKE3 Merkle root. The transfer body encodes
the scheme byte `02`, sender root, recipient root, amount and nonce. A WOTS+C
signature authenticates the BLAKE3 digest of these 81 bytes under the transfer
namespace. Its slot, label and path open the one-time public key to the sender
root. The slot advances even if the transfer never reaches consensus. The
account nonce advances only on execution.
