# Security policy

Do not report suspected vulnerabilities in public issues. Use GitHub's private vulnerability reporting for this repository. Include the affected version, impact, and a minimal reproduction that does not contain real credentials or supply-chain data.

## Deployment notes

- Keep `CHALOTRACE_ADMIN_TOKEN` secret and use a distinct high-entropy value per installation.
- Serve public deployments behind HTTPS; the service itself listens on plain HTTP.
- Restrict database credentials and filesystem access to the service account. Store database URLs with credentials outside source control.
- Back up SQLite consistently with the provided backup example, or use `pg_dump` for PostgreSQL. Encrypt and store backups off-host, restrict access, and regularly test restores in an isolated environment.
- Private signing keys belong in client OS keystores or hardware-backed key-management systems, never in the ledger database. The included key-file example is for local evaluation only.
- Integrate a vetted identity or certification provider before treating issuer labels as real-world identities. A valid signature authenticates possession of a key, not the issuer's identity, location, or ethical status of goods.
- PostgreSQL migrations are included, and an opt-in live-database integration test is available, but deployment-specific migrations, concurrency behavior, backup/restore, load, and operational procedures must be validated before production use. The default automated suite runs only with SQLite.
- Use the `anchor_heads` example to timestamp head manifests with OpenTimestamps and retain both manifest and proof off-host. This proves existence of the exact snapshot by a block time; it does not prove the snapshot's truth or identity.
- Review the iOS/Android signing adapters in `mobile/README.md` against the deployment's supported devices. Android hardware security level is device-dependent; the iOS Ed25519 example uses Keychain-protected key data and is not Secure Enclave-backed.

The project does not provide production OS-keystore/HSM adapters, TLS termination, identity verification, multi-instance coordination, or deployment-specific recovery guarantees. These must be designed and reviewed for each deployment.
