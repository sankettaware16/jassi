# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub: **Security → Report a vulnerability** on this
repository. Do not open a public issue. Include the version, steps to reproduce and the impact.
You can expect an acknowledgement within a few days.

## Supported versions

Only the latest release on the default branch receives fixes.

## Operating Jassi safely

- Back up `.env`: it holds the database password and the key that encrypts stored API keys.
- Put the web UI behind HTTPS (see [docs/INSTALL.md](docs/INSTALL.md)).
- Treat firewall block-list tokens like passwords and revoke any you no longer use.
