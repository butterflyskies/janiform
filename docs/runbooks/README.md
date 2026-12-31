# Runbooks

Operator and integrator runbooks for janiform, one per deployment shape.
They follow the design as it is decided, so each states the commit of the
design it describes, and the ADRs and design pages win where they differ.

[Operator stories](../operator-stories.md) collect the tasks and failure
outcomes these runbooks need to explain. Their status labels distinguish
today's contract from decided but unbuilt behaviour, proposals and open
design questions.

| Shape | Runbook |
|---|---|
| One instance, an external issuer (Dex, Authelia) | not yet written |
| One instance, janiform's own issuer | [one-instance.md](one-instance.md) (its SQLite store section only) |
| Several instances on a shared store | [multi-instance.md](multi-instance.md) |
| Embedded in a multitenant application, behind its own configuration | not yet written |

[keycloak.md](keycloak.md) covers access tokens from Keycloak that
janiform refuses with a 401. [outbound-tls.md](outbound-tls.md) covers
hybrid key exchange on the TLS connections janiform opens.

[Warnings and errors in the log](../log-messages.md) explains each line
janiform logs at `WARN` or `ERROR`, for every deployment shape.
