# Security policy

WRAP runs commands on remote Windows machines, so please report vulnerabilities privately.

**Report a vulnerability:** open the [Security tab](https://github.com/Muhammad-Midhlaj/WinSSH/security/advisories/new) of this repository and choose *Report a vulnerability*. Please don't open a public issue for it.

Include the version or commit, the configuration that matters (network mode, key or certificate, policy rule) and the steps that show the problem. Remove your own keys, access files (`.wrapkey`) and host names first.

Fixes are made on `main`; there are no maintained older versions yet.

The security model is described in [the operator's guide](docs/GUIDE.md#security-model-in-brief) and in [docs/PROTOCOL.md](docs/PROTOCOL.md). The private keys under `server/crates/wrap-relay/tests/fixtures/pki` and in `server/crates/wrap-proto/tests/data/ssh_keys.rs` were made for the tests and open nothing.
