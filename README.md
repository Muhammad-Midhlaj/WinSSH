<p align="center">
  <img src="docs/assets/hero.svg" width="100%" alt="WinSSH: send a command to a Windows machine. It never runs twice. A parcel addressed to wrap://host/build-07 carries the command Restart-Service web and is stamped: ran once.">
</p>

<p align="center">
  <a href="https://github.com/Muhammad-Midhlaj/WinSSH/actions/workflows/ci.yml"><img src="https://github.com/Muhammad-Midhlaj/WinSSH/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-C6985B" alt="License: GPL-3.0"></a>
  <img src="https://img.shields.io/badge/host-Rust-152033" alt="Host written in Rust">
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20%7C%20Server-152033" alt="Runs on Windows 10, 11 and Server">
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-C4372A" alt="Pull requests welcome"></a>
</p>

<p align="center">
  <b><a href="#try-it">Try it</a></b> ·
  <b><a href="#how-it-works">How it works</a></b> ·
  <b><a href="#pick-something-to-build">Contribute</a></b> ·
  <b><a href="docs/GUIDE.md">Operator's guide</a></b> ·
  <b><a href="docs/PROTOCOL.md">Protocol</a></b>
</p>

**WinSSH lets AI agents and scripts run commands on Windows machines safely.** You install one service, hand the agent one key file, and it can run programs, stream their output and move files. It feels like SSH, but it speaks its own protocol, WRAP, made for callers that retry.

## Why not just SSH?

Your agent runs `Restart-Service web`. The Wi-Fi drops. **Did the command run?**

A person would log in and look. An agent retries, and now the service has restarted twice. Swap that command for a payment job or a database migration and it stops being funny.

WinSSH gives every command an id, and the host writes that id in a ledger before it does anything:

<p align="center">
  <img src="docs/assets/dropped-connection.svg" width="100%" alt="1. The agent sends a command with an id. 2. The line drops; the job keeps running. 3. The agent sends the same id again. 4. The host returns the stored result, and nothing reruns.">
</p>

The ledger is on disk, so this holds when the service restarts too. And if the host can't know how a command ended, say after a power cut, it tells the agent so instead of guessing.

## What you get

| | |
|---|---|
| **One file to connect** | Create a key, download `agent.wrapkey`, give it to the agent. Or paste a public key you already have, like `~/.ssh/id_ed25519.pub`. |
| **Closed by default** | Only your Tailscale network, or only the addresses you list, can reach the port. The firewall rule is written for you. |
| **Agents on a short leash** | Commands run as an account without administrator rights. A policy file says which programs, folders and limits each agent gets. |
| **Nothing left behind** | Each session's processes live in a Windows Job Object with CPU, memory and time limits, and end with the session. |
| **A log you can check** | Every request is recorded in a hash-chained audit log. `wrapd verify-audit` checks that the chain is unbroken. |
| **Works behind NAT** | The host can listen, dial out, or meet the agent at a relay that only sees encrypted traffic. |

## Try it

There's no ready-made download yet, so you build it. You need Windows, [Rust](https://rustup.rs) and the Visual Studio 2022 C++ Build Tools.

```powershell
git clone https://github.com/Muhammad-Midhlaj/WinSSH
cd WinSSH\server
$env:AWS_LC_SYS_PREBUILT_NASM = 1     # or install NASM
cargo build --release -p wrapd -p wrap-client
cd target\release
```

**On the Windows machine you want to reach**, in an administrator prompt:

```powershell
.\wrapd.exe setup                    # uses Tailscale if it's connected
.\wrapd.exe key new my-agent         # writes my-agent.wrapkey
```

No Tailscale? Name the agent's address instead: `.\wrapd.exe setup --network direct --allow 192.168.1.20`

**On the agent's machine**, with that one file:

```powershell
.\wrap-client.exe --access my-agent.wrapkey exec --shell cmd "whoami"
```

Treat the `.wrapkey` file like a password: anyone who has it can connect. `wrapd key remove my-agent` takes the access back and ends its open sessions.

Prefer PowerShell, a window with buttons, or your own certificates? The [operator's guide](docs/GUIDE.md) covers all three.

## How it works

```mermaid
flowchart LR
    subgraph A["Agent"]
        C["wrap-client (Rust)<br/>or WrapClient (PowerShell)"]
    end
    subgraph H["Windows host: wrapd service"]
        G["Network gate"] --> P["Policy"] --> L["Ledger"] --> J["Job Object<br/>low-privilege account"]
        L -.-> U["Audit log"]
    end
    C == "mutual TLS" ==> G
    J -- "output and exit code" --> C
```

Agents use a small set of verbs, such as `execute`, `read_file`, `write_file` and `kill_process`. The [protocol specification](docs/PROTOCOL.md) defines every byte, with a [JSON Schema](schema/wrap-v1.schema.json) for each message, so you can write a client in any language.

## Pick something to build

These are real gaps, not busywork. Open an issue to say you're taking one, or just ask where to start.

| If you like | Build this | Start here | Size |
|---|---|---|---|
| **Linux or macOS** | Get `wrap-client` building and tested there. The code was written with it in mind, but that build is unverified. | [`server/crates/wrap-client`](server/crates/wrap-client) | Small |
| **Testing** | Turn an uncovered case into a test: a revoked certificate, a certificate from the wrong issuer, a full disk quota. | [What isn't verified yet](docs/TESTING.md#status) | Small |
| **AI agents** | An MCP server, so assistants can use WinSSH as a tool. | [`wrap-client --json`](server/crates/wrap-client/README.md) | Medium |
| **Python, Go or TypeScript** | A native client for your language. | [Protocol](docs/PROTOCOL.md) and [schema](schema/wrap-v1.schema.json) | Medium |
| **Windows internals** | Review the Job Object, token and impersonation code. | [`server/crates/wrapd/src/win`](server/crates/wrapd/src/win) | Medium |
| **Breaking things** | Attack the threat model and tell us privately what gave way. | [Security policy](SECURITY.md) | Open-ended |
| **Packaging** | Signed releases and a `winget` package. | [`host-app`](host-app) | Medium |

You don't need a server or administrator rights to work on it: the tests start their own hosts on your machine. [CONTRIBUTING.md](CONTRIBUTING.md) takes you from clone to first pull request.

## Where it stands

WinSSH is young. The protocol works end to end and has a large test suite, and it's in use on a real Windows 11 machine. But it hasn't had an independent security audit, and there's no stable release yet. Try it on machines you can afford to experiment with, and read [what is and isn't verified](docs/TESTING.md#status) before you trust it with more.

## License

[GPL-3.0](LICENSE), version 3 only. Copyright (C) 2026 Muhammad Midhlaj. You can use, study, share and change it; if you distribute a changed version, share its source too. The libraries it uses keep their own licenses.
