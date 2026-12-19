# Constantinople Engine

Assembly for the full Constantinople validator stack.

This crate wires together:

- `constantinople-application`
- `commonware-glue::stateful`
- erasure-coded marshal
- simplex consensus

The validator set stays fixed. Each epoch uses a fresh WOTS+C tree per
voter. The schedule registers four roots and 1,024 one-time slots per voter
per epoch. A successful view normally spends two slots. Timeouts and crashes
also spend slots. If too few voters have keys left, the epoch cannot finish.

```text
height        254        255                   256          511
epoch           0          0                     1            1
header                root for epoch 1                  root for epoch 2
                         |                                    |
quorum proof             +--> next genesis                   +--> ...
```

Marshal and the application persist across epochs. The epoch driver syncs
the direct boundary finalization before acknowledging that block. After a
restart it restores the next genesis from the durable proof. Simplex keeps
a separate vote journal per epoch. A voting seed must stay with its original
journals and have only one writer.

The engine is runtime and network-agnostic. Tests can run it under the
deterministic runtime and simulated networking, while production can supply a
real runtime and transport.
