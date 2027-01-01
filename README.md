<div align="center">

# lazypivpn

**A lazygit-style terminal UI for your PiVPN (OpenVPN) server.**
Give dad's TV access to Jellyfin and nothing else. See who is connected, add or revoke VPN profiles, all without remembering a single command.

![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux%20%C2%B7%20Raspberry%20Pi-C51A4A?logo=raspberrypi&logoColor=white)
![VPN](https://img.shields.io/badge/PiVPN-OpenVPN-EA7E20?logo=openvpn&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
[![CI](https://github.com/Menno-Gijzen/LazyPiVPN/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Menno-Gijzen/LazyPiVPN/actions/workflows/ci.yml)

<img src="docs/img/demo.gif" alt="Adding a VPN profile that can only reach Jellyfin: fill in the target, check the preview of every step, apply" width="900">

[Try the demo](#try-it-without-a-server) · [Install](#install) · [Keys](#keys) · [Safety](#safety)

</div>

---

## What is it?

[PiVPN](https://pivpn.io) makes it easy to run an OpenVPN server on a Raspberry Pi. Managing it later is another story: `pivpn add`, `pivpn -c`, digging through `journalctl`, hand-writing `iptables` rules when you want to give someone access to *only* your media server…

**lazypivpn** puts all of that on one screen. It runs on the VPN server itself (`sudo lazypivpn`), is a single static binary, and every action is one labelled key with a preview before anything changes. You can open it after six months and still know what to do.

### What you can do with it

| | |
|---|---|
| 👀 **See everything at a glance** | All profiles with status (connected, idle, expired, revoked), VPN IP, real IP, connected since, traffic, expiry (with a warning from 30 days ahead) and *last seen* — plus a live connect/disconnect log. |
| ➕ **Add profiles** | A normal full-access profile, or a **limited** one. |
| 🔒 **Limit a profile to specific hosts and ports** | "My dad's tablet may reach the media server on port 8080 and the photo server on 80/443 — nothing else." lazypivpn writes the firewall rules and a split-tunnel client config for you. |
| 🗑️ **Revoke profiles safely** | Revokes through PiVPN, kicks the device off immediately, and cleans up its firewall rules. |
| 🔁 **Take over hand-written rules** | Already limited some clients with your own `iptables` lines? lazypivpn finds simple allow-lists and can convert them into rules it manages. |
| 📲 **Get the profile onto a device** | Shows a ready-to-copy `scp` command for the `.ovpn` file (or a QR code when it fits). |
| ⚙️ **Change settings in the app** | New IP address for your Pi? Edit it in the settings screen; no file editing needed. |

> [!NOTE]
> lazypivpn is an independent project and is not affiliated with PiVPN or OpenVPN.

---

## A quick tour

### Everything on one screen

<img src="docs/img/overview.png" alt="lazypivpn main screen: server status, profiles, connected clients, details of the selected profile and the connection log" width="800">

### Limited profiles: access to just what's needed

Press `l` and fill in what the device may reach. Each target is an IP, optionally with ports (`443,8443,22`) and a protocol. Everything else is blocked.

<img src="docs/img/form.png" alt="Add limited profile form with two targets" width="800">

### Every change is previewed first

Nothing happens until you confirm. The preview lists every step: the exact firewall rules, the `pivpn` command, the client config file and the change to `/etc/iptables/rules.v4`.

<img src="docs/img/preview.png" alt="Preview of all steps before applying a new limited profile" width="800">

### Take over rules you wrote by hand

If you already restricted clients with your own `iptables` lines, lazypivpn detects simple per-client allow-lists, shows exactly which lines it would remove, and what the client will be limited to afterwards.

<img src="docs/img/takeover.png" alt="Takeover screen listing hand-written rules for one client" width="800">

### Settings without editing files

Press `s` to change configuration values, for example the `user@host` shown in the copy-ready `scp` command when your Pi gets a new address.

<img src="docs/img/settings.png" alt="Settings screen" width="800">

> All screenshots use made-up names and documentation IP ranges. You can open this exact demo yourself; see [Try it without a server](#try-it-without-a-server).

---

## How it works

```mermaid
flowchart LR
    you([You]) -->|keys| tui[lazypivpn TUI]
    tui -->|reads| state[(server.conf · setupVars.conf<br/>easy-rsa index · status log<br/>journalctl)]
    tui -->|preview → confirm| plan{{Plan}}
    plan -->|pivpn add / revoke| pivpn[PiVPN]
    plan -->|ccd file| ccd[/client config dir/]
    plan -->|own chains only| fw[iptables<br/>LAZYPIVPN · LAZYPIVPN-IN]
    plan -->|marked block| rules[/etc/iptables/rules.v4/]
```

- **Reading** is passive: lazypivpn reads PiVPN's and OpenVPN's own files, the status log and the journal.
- **Changing** always builds a *plan* first. You see it, you confirm it, and only then is it applied, step by step, with a log line for each step.
- **Certificates stay with PiVPN.** Profiles are only created and revoked through `pivpn add` / `pivpn revoke`.
- **Firewall rules live in their own chains.** Your existing rules, Docker's rules and UFW are left alone.

A **limited profile** is a split tunnel. The device keeps its own internet and DNS, and only traffic to its targets goes through the VPN. The firewall does the real enforcement: ACCEPT for each target, then DROP for everything else from that device's fixed VPN IP.

---

## Try it without a server

The demo runs on a made-up server inside a throw-away folder. It needs no root, no PiVPN, and changes nothing real. With Go installed, on Linux or macOS:

```sh
go run github.com/Menno-Gijzen/LazyPiVPN/cmd/lazypivpn@latest --demo
```

Or [download the binary](#download-a-binary-no-go-needed) and run `lazypivpn --demo` without `sudo`. Needs v0.3.0 or later.

---

## Install

### Requirements

- A Linux server with stock **PiVPN using OpenVPN** (tested: Raspberry Pi OS / Debian, arm64).
- Root access (the firewall, PKI and client config dir are root-owned).
- `iptables` and `iptables-restore`; `journalctl` for connection history; `pivpn` on `PATH`.
- Go (see `go.mod`), only if you build from source or use `go install`.

WireGuard and plain (non-PiVPN) OpenVPN are not supported yet.

### Download a binary (no Go needed)

Available from v0.1.1. Pick the file for your server; `dpkg --print-architecture` tells you which:

| Output | File |
|---|---|
| `arm64` | `lazypivpn-linux-arm64` |
| `armhf` | `lazypivpn-linux-armv6` |
| `amd64` | `lazypivpn-linux-amd64` |

On the server, for `arm64`:

```sh
FILE=lazypivpn-linux-arm64
BASE=https://github.com/Menno-Gijzen/LazyPiVPN/releases/latest/download
curl -fLO "$BASE/$FILE" && curl -fLO "$BASE/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS   # must say: OK
sudo install -m 0755 "$FILE" /usr/local/bin/lazypivpn
sudo lazypivpn
```

### Verify a download

Releases from v0.3.0 on are built on GitHub and signed. With the [GitHub CLI](https://cli.github.com) you can check that a binary was built by this repository's release workflow:

```sh
gh attestation verify lazypivpn-linux-arm64 --repo Menno-Gijzen/LazyPiVPN \
  --signer-workflow Menno-Gijzen/LazyPiVPN/.github/workflows/release.yml
```

No error means the check passed. You need to be logged in with `gh auth login`. If gh says `unknown command "attestation"`, it is too old (the 2.46 packaged by Ubuntu, for example); install the current version from the link above.

### With `go install`, on the server itself

Needs v0.1.1 or later, and the Go version from `go.mod`:

```sh
go install github.com/Menno-Gijzen/LazyPiVPN/cmd/lazypivpn@latest
sudo install -m 0755 "$(go env GOPATH)/bin/lazypivpn" /usr/local/bin/lazypivpn
sudo lazypivpn
```

### Build and copy to your Pi

```sh
make test          # go test + go vet
make pi            # static linux/arm64 binary -> dist/lazypivpn-linux-arm64
```

```sh
sha256sum dist/lazypivpn-linux-arm64
scp dist/lazypivpn-linux-arm64 pi@example.com:lazypivpn.new
ssh pi@example.com
sha256sum ~/lazypivpn.new        # compare with the local checksum
sudo install -m 0755 ~/lazypivpn.new /usr/local/bin/lazypivpn
sudo lazypivpn
```

`make deploy` does the `scp` step for you using `LAZYPIVPN_DEPLOY_TARGET` from a local `.env`. It copies the binary to the remote user's home folder (never to the world-writable `/tmp`), prints the local SHA-256, and prints the `sha256sum` and `install` commands for you to run. It never installs anything itself. `make build` builds for the current machine.

---

## Usage

```
sudo lazypivpn [--env <file>]
lazypivpn --demo             # made-up server, no root needed
lazypivpn --fixture <dir>    # like --demo, on a copy of your own directory tree
lazypivpn --version
```

> [!IMPORTANT]
> **Run it inside `tmux` or `screen`, from your LAN, not over the VPN it manages.** Revoking a client restarts OpenVPN, which drops every VPN session, yours included.

Without root it says so and exits, except with `--demo` or `--fixture`. While a change is being applied, `ctrl+c`, `Q` and SIGINT/SIGTERM/SIGHUP do not interrupt it. The keys show "applying — please wait", and a signal quits only after the apply has finished. Commands such as `pivpn add` have no timeout; if one hangs, kill it from another shell.

### Keys

The Server, Profiles and Connected panels are on the left. The details of the selection and the connection log are on the right. The bottom bar always shows the keys that work right now.

| Key | Action |
|---|---|
| `tab`, `1` `2` `3` | Switch focus / jump to a panel |
| `j` / `k`, arrows | Move the selection |
| `a` | Add a full-access profile |
| `l` | Add a limited profile (targets: IP, optional comma-separated ports like `443,8443,22`, tcp/udp; tcp is assumed when ports are given) |
| `e` | Edit the access of the selected profile |
| `d` | Revoke the selected profile (confirmation required) |
| `D` | Disconnect the selected profile; other clients stay connected. The device can reconnect right away (to block it, revoke it). Needs a [one-time setup](#disconnecting-one-device) |
| `c` | Show and copy the `scp` command for the profile's `.ovpn` |
| `q` | Show a QR code of the `.ovpn`. Most inline `.ovpn` files are too large for one QR code; use `c` then |
| `x` | Remove the `.ovpn` copy from the server (PiVPN keeps the key and a second copy, `/etc/openvpn/easy-rsa/pki/<name>.ovpn`. To block a device, revoke it) |
| `o` | Restore a missing `.ovpn`. Uses PiVPN's second copy, or makes the file again with `pivpn add -o` if that copy is missing or the server address or port changed. The certificate, VPN IP and limits stay the same |
| `v` | Show or hide revoked profiles (hidden by default; they stay in PiVPN's records and their names remain taken) |
| `F` | Repair missing firewall hooks, limits that no longer match a client's VPN IP, or an unreadable CRL |
| `T` | Take over hand-written per-client rules |
| `s` | Settings |
| `r` | Refresh |
| `?` | Help |
| `Q` | Quit |

**Mouse.** Click a panel or a row to select it, and click a key hint (in the bottom bar or a dialog) to use it. Form fields are clickable too, and the wheel scrolls lists and previews. To select text in the terminal, hold Shift while dragging (Option in iTerm2).

Inside forms: `tab`/`shift+tab` move between fields, `enter` goes to the review (nothing is applied until you confirm there), `ctrl+d` deletes a target row, `esc` cancels.

**Password.** Both add forms have an optional password. The device then asks for it when it connects, so a copied `.ovpn` is not enough. Type it twice; it is not shown. Nobody can look it up or reset it later: if it is lost, revoke the profile and add a new one under another name.

---

### Disconnecting one device

`D` drops the connection of one profile, for example so a device picks up new limits. It uses OpenVPN's management socket, which PiVPN leaves off. Add these lines to `/etc/openvpn/server.conf`:

```
management /run/openvpn-mgmt.sock unix
management-client-user root
```

Then restart OpenVPN once (all clients reconnect briefly):

```sh
sudo systemctl restart openvpn@server
```

Keep the second line: without it, every user on the server can control the VPN through the socket. Only a unix socket without a password file is supported. The device is told to reconnect, so it usually comes back within seconds.

---

## Configuration

Most values are detected automatically from PiVPN's `setupVars.conf` and OpenVPN's `server.conf`. Override only what you need, in a `.env` file or from the settings screen (`s`).

<details>
<summary><b>Where the configuration is read from, and all keys</b></summary>

Lookup order: `--env <file>`, then `/etc/lazypivpn/.env`, then `./.env`. Real environment variables always win over the file. When running as root, only `/etc/lazypivpn/.env` (or the `--env` file) is read, and it must be owned by root and not group- or world-writable. `.env.example` lists every key.

| Variable | Default | Meaning |
|---|---|---|
| `LAZYPIVPN_SSH_TARGET` | empty | `user@host` used in the copied `scp` command, as seen from your laptop |
| `LAZYPIVPN_DEPLOY_TARGET` | empty | Dev only: `user@host` for `make deploy` (read by the Makefile, not by the program) |
| `LAZYPIVPN_BACKEND` | `auto` | `auto` or `pivpn` |
| `LAZYPIVPN_CHAIN` | `LAZYPIVPN` | Name of the tool's own forward chain; the input chain is `<chain>-IN` (max 24 chars of `A-Za-z0-9_-`) |
| `LAZYPIVPN_BACKUP_DIR` | `/var/backups/lazypivpn` | Timestamped backups (newest 20 kept) |
| `LAZYPIVPN_CHANGE_LOG` | `/var/log/lazypivpn.log` | Every applied change is appended here |
| `LAZYPIVPN_SETUPVARS` | `/etc/pivpn/openvpn/setupVars.conf` | PiVPN settings |
| `LAZYPIVPN_SERVER_CONF` | `/etc/openvpn/server.conf` | OpenVPN server config |
| `LAZYPIVPN_CCD_DIR` | auto | Client config dir (from `server.conf`) |
| `LAZYPIVPN_PKI_DIR` | auto | easy-rsa PKI directory |
| `LAZYPIVPN_STATUS_FILE` | auto | OpenVPN status file (from `server.conf`) |
| `LAZYPIVPN_OVPN_DIR` | auto | Directory with `.ovpn` files (from `setupVars.conf`) |
| `LAZYPIVPN_UNIT` | `openvpn@server` | systemd unit of the OpenVPN server |

Example `.env` (documentation addresses only):

```sh
LAZYPIVPN_SSH_TARGET=pi@example.com
LAZYPIVPN_CHAIN=LAZYPIVPN
```

**Settings screen.** Changes show a preview and need confirmation. They are written atomically to the env file that was loaded (or to `/etc/lazypivpn/.env` when running as root) and take effect without a restart. `LAZYPIVPN_CHAIN` and any key overridden by a real environment variable are read-only; `LAZYPIVPN_DEPLOY_TARGET` is dev only and not shown.

The settings screen runs as root, so it can point the change log and backup directory at any path on the system. Pick dedicated locations; the tool writes and prunes only its own files there (`rules.v4.*`, `ccd-*`).

</details>

---

## Safety

lazypivpn is built so it cannot quietly break the firewall you already have.

- **Own chains only.** Rules live in `LAZYPIVPN` (forward) and `LAZYPIVPN-IN` (input). They are changed with `iptables-restore --noflush`, limited to those chains. No other chain is flushed, reordered or edited, apart from the tool's own jump rules and rules you confirmed during takeover.
- **Preview and explicit confirmation for every change**, with a check at apply time that nothing changed since the preview.
- **Backups and a change log.** Every firewall change first makes a timestamped backup; every applied step is logged.
- **PiVPN stays in charge of certificates.** The easy-rsa PKI is never written directly.
- **No `netfilter-persistent save`.** That command would copy Docker's runtime rules into `rules.v4`. lazypivpn only rewrites its own marked block in `/etc/iptables/rules.v4`, after validating the whole file with `iptables-restore --test`.

<details>
<summary><b>Full safety model and known limits</b></summary>

- **Hooks at position 1.** Jumps into the tool's chains are inserted at position 1 of `FORWARD`, `DOCKER-USER` (when present) and `INPUT`, so they run before other rules. Another tool can still insert a rule above them later. lazypivpn checks this at every refresh: if a hook is missing, or another rule can accept VPN traffic first, a banner offers a repair (`F`).
- **The VPN interface is looked up, not guessed.** The hooks use the interface that holds the server's VPN IP. If its name changes, for example from `tun0` to `tun1`, a banner offers a repair (`F`).
- **If adding a limited profile fails halfway**, the profile can exist without its limits. The error says so and offers to revoke it.
- **Persistence.** The tool rewrites only a marked block (`# BEGIN lazypivpn` … `# END lazypivpn`) in `/etc/iptables/rules.v4`. Every firewall change first makes a timestamped backup and validates the new file with `iptables-restore --test`. Only then does it touch the live firewall, and the file is written last. It never calls `netfilter-persistent save` or `reload`.
- **Never run `netfilter-persistent save` while lazypivpn's chains are live.** It writes the chains into `rules.v4` without the block markers. lazypivpn detects its rules outside the block and refuses every firewall change ("rules.v4 contains lazypivpn rules outside its block") until you fix the file by hand: restore the newest backup from the backup directory, or delete the saved `LAZYPIVPN`/`LAZYPIVPN-IN` lines outside the block.
- **Stale-plan guards.** A plan is checked against the current state at apply time; if something changed since the preview, it is refused and you start over.
- **Change log.** Every applied change is appended to the change log with an RFC3339 timestamp, the plan title and one line per change.
- **Certificates.** Profiles are created and revoked only through `pivpn add -n <name> nopass -d <days>` (without `nopass` for a profile with a password) and `pivpn revoke -y <name>`. `pivpn add -o -n <name>` only makes the `.ovpn` of an existing certificate again; lazypivpn then puts the client's ccd file back, because that command changes its VPN IP.
- **Profile passwords.** lazypivpn types the password into `pivpn`'s own prompt. It is never in the preview, the change log, an error message or a command that lazypivpn runs. PiVPN itself does pass it on to easy-rsa and OpenSSL as a command argument, so while the key is being made, other users and services on the server can see it in the process list.
- **CRL permissions.** PiVPN's revoke copies the new certificate revocation list with root-only permissions, after which OpenVPN refuses *every* client. lazypivpn restores readable permissions right after each revoke, and warns (with an `F` repair) when the CRL is unreadable.
- **A revoke is verified.** `pivpn revoke` can report success when easy-rsa failed. lazypivpn checks the easy-rsa index and OpenVPN's CRL first, and keeps the client's limits when the certificate is not really revoked.
- **Limits apply to open connections too.** When you limit a client or remove a target, connections it already had to other hosts stop working.
- **Limits are checked against the client's VPN IP.** If the IP was changed outside lazypivpn, the profile is marked `[NOT limited]` until you repair it with `F`. Running `pivpn add -o` yourself also changes the IP, so restore an `.ovpn` with `o` instead. Rules saved by v0.1.1 or older are also offered for an update; until then they do not cut open connections.
- **Pi-hole names.** If PiVPN was set up with Pi-hole, it lists each client's address in `/etc/pivpn/hosts.openvpn`. lazypivpn corrects the client's own line when it changes a VPN IP and lets Pi-hole read the file again. Other lines are left alone.
- **Revoking a connected or limited profile restarts OpenVPN briefly**, so the session is dropped immediately. Other connected clients reconnect automatically. Changing a connected full-access profile to limited also restarts OpenVPN when its VPN IP changes, so the device comes back on its fixed IP.
- **Fixed VPN IPs never collide with live sessions.** A new fixed IP skips every ccd IP, every address a connected client holds (also from the dynamic pool) and the server's own address.
- **Takeover converts only simple per-client allow-lists** (per-client ACCEPT to host/port, then DROP). Anything else is listed as "can't convert" and left untouched. Before conversion, `rules.v4` and the affected ccd files are backed up. After takeover the client's limits sit in lazypivpn's chains, which are hooked in at the top of `FORWARD`/`DOCKER-USER` (and `INPUT`). Any other hand-written restriction for that client that was placed *before* the converted lines no longer applies to it. Review such rules before taking over.

**Limited profiles in detail.** The ccd file contains `push-remove redirect-gateway`, `push-remove dhcp-option`, `push-remove block-outside-dns`, and one `push "route <ip> 255.255.255.255"` per target. The firewall rules are the real enforcement: ACCEPT per target, then DROP for that client's VPN IP (for example `10.8.0.6` allowed to `192.0.2.20` port `443/tcp`, nothing else). Every client keeps a fixed VPN IP via `ifconfig-push`.

**Known limits**

- **Client-to-client traffic.** A limited client cannot reach other VPN clients, but this relies on OpenVPN's `client-to-client` being off, so VPN-to-VPN traffic passes through the kernel firewall. If `client-to-client` is on in `server.conf`, the tool warns that the firewall cannot see that traffic.
- **IPv6.** Rules cover IPv4 only. If the server forwards IPv6 to VPN clients, limited profiles are not restricted over IPv6; the tool warns when it detects this.
- The tool does not manage server-wide OpenVPN settings (port, protocol, cipher, DNS).

</details>

---

## Contributing

Bug reports, ideas and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, see [SECURITY.md](SECURITY.md). Changes per release are in [CHANGELOG.md](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE).
