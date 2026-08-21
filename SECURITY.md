# Security Policy

## Supported versions

Only the latest commit on the default branch is supported during the initial release series.

## Reporting a vulnerability

Do not open a public issue containing credentials, domain data, event exports, database files, KDS root keys, or other sensitive material. Use the repository owner’s private security-reporting channel and include a minimal reproduction with synthetic data whenever possible.

If a report involves a request to add credential extraction, password derivation, persistence, stealth, or other domain-compromise functionality, it is outside the project’s supported scope and will not be accepted.

## Data-handling expectations

Contributors must use fictional fixtures in tests. Pull requests must not include real account names, distinguished names, passwords, hashes, Kerberos tickets, KDS root keys, `NTDS.DIT`, or production event exports. Sanitized metadata should still be reviewed for accidental disclosure before publication.
