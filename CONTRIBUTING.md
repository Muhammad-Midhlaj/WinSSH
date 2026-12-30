# Contributing to WinSSH

Thanks for looking. Bug reports, questions, documentation fixes and code are all welcome, and a small first pull request is a good one.

## From clone to first test

You need Windows 10 or 11, [Rust](https://rustup.rs) (stable) and the Visual Studio 2022 C++ Build Tools. You don't need administrator rights.

```powershell
git clone https://github.com/Muhammad-Midhlaj/WinSSH
cd WinSSH\server
$env:AWS_LC_SYS_PREBUILT_NASM = 1     # or install NASM
cargo test --workspace
```

The tests start their own hosts on your machine and stop them again. Nothing is installed. If Smart App Control blocks freshly built programs, use the container scripts in [docs/TESTING.md](docs/TESTING.md).

## Find your way around

| Path | What's there |
|---|---|
| [`server/crates/wrap-proto`](server/crates/wrap-proto) | Message framing, envelopes, canonical JSON, the audit chain. No Windows code, so it's the easiest place to start. |
| [`server/crates/wrapd`](server/crates/wrapd) | The Windows service: network gate, policy, ledger, jobs, audit. |
| [`server/crates/wrap-client`](server/crates/wrap-client) | The Rust client, as a command and a library. |
| [`server/crates/wrap-relay`](server/crates/wrap-relay) | The optional relay for hosts behind NAT. |
| [`client/`](client) | The WrapClient PowerShell module, its tests and its setup wizard (C#). |
| [`host-app/`](host-app) | The WRAP Host app: setup, network and keys in one window (C#). |
| [`schema/`](schema) | A JSON Schema for every message and audit record. |
| [`test/`](test) | Container, native and virtual machine suites. |

[ARCHITECTURE.md](server/ARCHITECTURE.md) shows how the server fits together, and [DESIGN-RATIONALE.md](docs/DESIGN-RATIONALE.md) records why. Looking for something to do? See [Pick something to build](README.md#pick-something-to-build).

## Before you open a pull request

Run these in `server/`:

```powershell
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- **Changed the PowerShell client?** Run the suites in `client/tests` too. GitHub runs them on Windows PowerShell 5.1 and PowerShell 7 for every pull request.
- **Changed what goes over the wire, or how the host behaves?** Update [docs/PROTOCOL.md](docs/PROTOCOL.md) in the same pull request. The specification is the source of truth.
- **Fixed a bug?** Add a test that fails without the fix.
- **Planning something big?** Open an issue first, so you don't spend a weekend on something that won't fit.

Never commit a real key, an access file (`.wrapkey`) or a certificate. The keys in the test folders were made for the tests and open nothing.

## Found a security problem?

Please don't open a public issue. [SECURITY.md](SECURITY.md) explains how to report it privately.

## License

Your contribution is licensed under [GPL-3.0](LICENSE), version 3 only, like the rest of the project.
