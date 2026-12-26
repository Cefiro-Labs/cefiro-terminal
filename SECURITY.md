# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Cefiro Terminal or its gateway micro-VM (including credential or Keychain handling, SSH/TLS host or certificate verification, automatic update verification, remote desktop protocols, or micro-VM isolation), please report it privately using either:

- **GitHub Private Vulnerability Reporting:** [Open a private security advisory](https://github.com/Cefiro-Labs/cefiro-terminal/security/advisories/new)
- **Email:** `security@cefiro.io`

Please include:

- A clear description of the issue and the affected component or file path.
- Steps to reproduce or a minimal proof of concept.
- Your assessment of potential impact (for example, credential disclosure, host-key bypass, arbitrary command execution, or gateway bypass).

Please do not open public GitHub issues for undisclosed security vulnerabilities. We acknowledge reports within 2 business days, prioritize critical vulnerabilities for immediate remediation, and aim to resolve medium- and high-severity vulnerabilities well within 60 days.

## Security Model & Auditing Pointers

- **Credentials and secrets:** Passwords, keys, and tokens are stored in the macOS Keychain (`src/keychain.rs`, service `Cefiro Terminal`) and never written to TOML configuration files. Encrypted profile exports use Argon2 key derivation and AES-GCM authenticated encryption with memory zeroization (`Cargo.toml`).
- **Transport and host verification:** Network TLS uses `rustls` (TLS 1.2+ and TLS 1.3 with perfect forward secrecy via `ring`) with native macOS certificates (`src/cert_store.rs`). SSH (`src/ssh.rs`) verifies host keys and certificates per gateway so overlapping private subnets never collide. Profiles configured with a gateway never fall back to a direct connection.
- **Automatic updates:** `src/updater.rs` downloads releases exclusively over HTTPS from GitHub Releases and verifies the SHA-256 digest, macOS code signature, and version before offering installation.
- **Gateway isolation:** VPN clients run inside a dedicated Linux micro-VM (`vm/`) rather than modifying the macOS host routing table.
- **Input and focus boundaries:** Snippets go through `TerminalView::insert_text_with_preview` without appending a Return key, and closing tabs never redirect password/sheet input to an open shell (`src/workspace.rs`).
