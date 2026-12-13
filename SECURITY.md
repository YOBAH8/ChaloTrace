# Security policy

Do not report suspected vulnerabilities in public issues. Use GitHub's private vulnerability reporting for this repository. Include the affected version, impact, and a minimal reproduction that does not contain real credentials or supply-chain data.

## Deployment notes

- Keep `CHALOTRACE_ADMIN_TOKEN` secret and use a distinct high-entropy value per installation.
- Serve public deployments behind HTTPS; the service itself listens on plain HTTP.
- Back up SQLite database files consistently and restrict filesystem access to the service account.
- Private signing keys belong on client devices or in a key-management system, never in the ledger database.
- A valid signature authenticates possession of a key, not the real-world identity, location, or ethical status of a shipment.
