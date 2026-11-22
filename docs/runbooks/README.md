# Runbooks

Operator and integrator runbooks for janiform, one per deployment shape.
They follow the design as it is decided, so each states the commit of the
design it describes, and the ADRs and design pages win where they differ.

| Shape | Runbook |
|---|---|
| One instance, an external issuer (Dex, Authelia) | not yet written |
| One instance, janiform's own issuer | [one-instance.md](one-instance.md) (its SQLite store section only) |
| Several instances on a shared store | [multi-instance.md](multi-instance.md) |
| Embedded in a multitenant application, behind its own configuration | not yet written |
