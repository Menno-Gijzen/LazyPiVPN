# lazypivpn

A lazygit-style terminal UI for managing a [PiVPN](https://pivpn.io) (OpenVPN) server and per-client firewall allow-lists. Everything is visible on screen and every action is one labelled key, so you can open it after months away and still add a client, limit one to a single machine, or revoke one without looking anything up.

- See all profiles: connected / idle / revoked, full or limited access, VPN IP, real IP, last seen, expiry, traffic.
- Add a full-access profile, or a **limited** profile that can reach only the hosts (and optionally ports/protocol) you list.
- Edit a profile's access, revoke a profile, take over hand-written allow-list rules.
- Get the `.ovpn` to a device: copy-ready `scp` command or QR code.

Runs on the server itself (`sudo lazypivpn`) and is a single static binary.

## Requirements

- Linux server with stock PiVPN using OpenVPN (tested target: Debian, arm64 Raspberry Pi).
- Root access (firewall, PKI and client-config-dir are root-owned).
- `iptables` and `iptables-restore`; `journalctl` for connect/disconnect history; `pivpn` on `PATH`.
- Go (see `go.mod`) to build from source.

WireGuard and plain (non-PiVPN) OpenVPN are not supported yet.

## Install

```sh
make test          # go test + go vet
make pi            # static linux/arm64 binary -> dist/lazypivpn-linux-arm64
```

Copy the binary to the server and install it:

```sh
sha256sum dist/lazypivpn-linux-arm64
scp dist/lazypivpn-linux-arm64 pi@example.com:lazypivpn.new
ssh pi@example.com
sha256sum ~/lazypivpn.new        # compare with the local checksum
sudo install -m 0755 ~/lazypivpn.new /usr/local/bin/lazypivpn
sudo lazypivpn
```

`make deploy` does the `scp` step for you using `LAZYPIVPN_DEPLOY_TARGET` from a local `.env`. It stages the binary in the remote user's home (never in world-writable `/tmp`), prints the local SHA-256, and prints the `sha256sum` and `install` commands for you to run; it never installs anything itself. `make build` builds for the current host.

## Configuration

Most values are auto-detected from PiVPN's `setupVars.conf` and OpenVPN's `server.conf`. Override only what you need in a `.env` file. Lookup order: `--env <file>`, then `/etc/lazypivpn/.env`, then `./.env`. Real environment variables always win over the file. When running as root, only `/etc/lazypivpn/.env` (or the `--env` file) is read, and it must be owned by root and not group/world-writable. `.env.example` lists every key.

| Variable | Default | Meaning |
|---|---|---|
| `LAZYPIVPN_SSH_TARGET` | empty | `user@host` used in the copied `scp` command, as seen from your laptop |
| `LAZYPIVPN_DEPLOY_TARGET` | empty | Dev-only: `user@host` for `make deploy` (read by the Makefile, not the program) |
| `LAZYPIVPN_BACKEND` | `auto` | `auto` or `pivpn` |
| `LAZYPIVPN_CHAIN` | `LAZYPIVPN` | Name of the tool-owned forward chain; the input chain is `<chain>-IN` (max 24 chars of `A-Za-z0-9_-`) |
| `LAZYPIVPN_BACKUP_DIR` | `/var/backups/lazypivpn` | Timestamped backups (newest 20 kept) |
| `LAZYPIVPN_CHANGE_LOG` | `/var/log/lazypivpn.log` | Every applied change is appended here |
| `LAZYPIVPN_SETUPVARS` | `/etc/pivpn/openvpn/setupVars.conf` | PiVPN settings |
| `LAZYPIVPN_SERVER_CONF` | `/etc/openvpn/server.conf` | OpenVPN server config |
| `LAZYPIVPN_CCD_DIR` | auto | Client-config-dir (from `server.conf`) |
| `LAZYPIVPN_PKI_DIR` | auto | easy-rsa PKI directory |
| `LAZYPIVPN_STATUS_FILE` | auto | OpenVPN status file (from `server.conf`) |
| `LAZYPIVPN_OVPN_DIR` | auto | Directory with `.ovpn` files (from `setupVars.conf`) |
| `LAZYPIVPN_UNIT` | `openvpn@server` | systemd unit of the OpenVPN server |

### Settings screen

Press `s` to edit the configuration values inside the TUI, e.g. when the server gets a new address and `LAZYPIVPN_SSH_TARGET` changes. Changes show a preview and need confirmation. They are written atomically to the env file that was loaded (or `/etc/lazypivpn/.env` when running as root) and take effect without restarting. `LAZYPIVPN_CHAIN` and any key overridden by a real environment variable are read-only; `LAZYPIVPN_DEPLOY_TARGET` is dev-only and not shown.

Note: the settings screen runs as root, so it can point the change log (`LAZYPIVPN_CHANGE_LOG`) and backup directory (`LAZYPIVPN_BACKUP_DIR`) at any path on the system. Pick dedicated locations; the tool writes and prunes only its own files there (`rules.v4.*`, `ccd-*`).

Example `.env` (documentation addresses only):

```sh
LAZYPIVPN_SSH_TARGET=pi@example.com
LAZYPIVPN_CHAIN=LAZYPIVPN
```

## Usage

```
sudo lazypivpn [--env <file>] [--fixture <dir>]
```

Not root: prints `lazypivpn needs root: run "sudo lazypivpn"` and exits (except in `--fixture` mode).

**Run it inside `tmux` or `screen`, from the LAN — not over the VPN it manages.** Revoking or reconnecting a client restarts OpenVPN, which drops every VPN session, yours included. While a change is being applied, `ctrl+c`, `Q` and SIGINT/SIGTERM/SIGHUP do not stop it: keys show "applying — please wait", and a signal quits only after the apply has finished. Commands such as `pivpn add` have no timeout; if one hangs, kill it from another shell.

### Demo mode

`--fixture <dir>` runs against a throw-away copy of a directory tree and a fake command runner. No root needed, nothing real is changed:

```sh
go run ./cmd/lazypivpn --fixture testdata/root
```

### Keys

Layout: Server, Profiles and Connected panels on the left; details of the selection and the connection log on the right. The bottom bar always shows the keys valid right now.

| Key | Action |
|---|---|
| `tab`, `1` `2` `3` | Switch focus / jump to panel |
| `j` / `k`, arrows | Move selection |
| `a` | Add a full-access profile |
| `l` | Add a limited profile (targets: IP, optional comma-separated ports like `443,8443,22`, tcp/udp; tcp is assumed when ports are given) |
| `e` | Edit access of the selected profile |
| `d` | Revoke the selected profile (confirmation required) |
| `c` | Show/copy the `scp` command for the profile's `.ovpn` |
| `q` | Show a QR code of the `.ovpn`. Most inline `.ovpn` files are too large for a single QR code; if so, use `c` instead |
| `x` | Remove the `.ovpn` copy from the server (it can only be recreated by adding a new profile) |
| `v` | Show/hide revoked profiles (hidden by default; they stay in PiVPN's records and their names remain taken) |
| `F` | Repair missing firewall hooks |
| `T` | Take over hand-written per-client rules |
| `s` | Settings (edit the env-file values, see below) |
| `r` | Refresh |
| `?` | Help |
| `Q` | Quit |

Inside forms: `tab`/`shift+tab` move between fields, `enter` goes to the review (nothing is applied until you confirm there), `ctrl+d` deletes a target row, `esc` cancels.

## Safety model

lazypivpn is built so it cannot quietly break an existing firewall.

- **Own chains only.** Rules live in `LAZYPIVPN` (forward) and `LAZYPIVPN-IN` (input). They are changed with `iptables-restore --noflush`, limited to those chains. No other chain is flushed, reordered or edited, apart from the tool's own jump rules and rules you confirmed during takeover.
- **Hooks at position 1.** Jumps into the tool's chains are inserted at position 1 of `FORWARD`, `DOCKER-USER` (when present) and `INPUT`, so Docker or other tools cannot reorder them away. If hooks go missing a banner offers a repair (`F`).
- **Persistence without `netfilter-persistent save`.** `netfilter-persistent save` would write Docker's runtime rules into `rules.v4`, and `reload` would flush Docker's live rules. Instead the tool rewrites only a marked block (`# BEGIN lazypivpn` ... `# END lazypivpn`) in `/etc/iptables/rules.v4`. Every firewall change first makes a timestamped backup and validates the new file with `iptables-restore --test`; only then does it touch the live firewall, and the file is written last. It never calls `netfilter-persistent save` or `reload`.
- **Never run `netfilter-persistent save` while lazypivpn's chains are live.** It writes the chains into `rules.v4` without the block markers. lazypivpn detects its rules outside the block and refuses every firewall change ("rules.v4 contains lazypivpn rules outside its block") until you fix the file by hand: restore the newest backup from the backup directory, or delete the saved `LAZYPIVPN`/`LAZYPIVPN-IN` lines outside the block.
- **Preview and explicit confirm for every change.** Adding, editing, revoking, repairing and taking over all show the exact ccd lines, files and iptables changes first; nothing is applied until you confirm.
- **Stale-plan guards.** A plan is checked against current state at apply time; if something changed since the preview, it is refused and you start over.
- **Change log.** Every applied change is appended to the change log with an RFC3339 timestamp, plan title and one line per change.
- **PiVPN stays in charge of certificates.** Profiles are created and revoked only through `pivpn add -n <name> nopass -d <days>` and `pivpn revoke -y <name>`. The easy-rsa PKI is never written directly.
- **Revoking a connected or limited profile restarts OpenVPN briefly**, so the session is dropped immediately. Other connected clients reconnect automatically. Changing a connected full-access profile to limited also restarts OpenVPN when its VPN IP changes, so the device comes back on its fixed IP.
- **Fixed VPN IPs never collide with live sessions.** A new fixed IP skips every ccd IP, every address a connected client holds (also from the dynamic pool) and the server's own address.
- **Takeover converts only simple per-client allow-lists** (per-client ACCEPT to host/port, then DROP). Anything else is listed as "can't convert" and left untouched. Before conversion, `rules.v4` and the affected ccd files are backed up. After takeover the client's limits sit in lazypivpn's chains, which are hooked in at the top of `FORWARD`/`DOCKER-USER` (and `INPUT`). Any other hand-written restriction for that client that was placed *before* the converted lines no longer applies to it, because the client's traffic is now accepted or dropped in lazypivpn's chain first. Review such rules before taking over.

### Limited profiles

A limited profile is a split tunnel: the client keeps its own internet and DNS, and only traffic to its targets goes through the VPN. Its ccd file contains `push-remove redirect-gateway`, `push-remove dhcp-option`, `push-remove block-outside-dns`, and one `push "route <ip> 255.255.255.255"` per target. Firewall rules are the real enforcement: ACCEPT per target, then DROP for that client's VPN IP (e.g. `10.8.0.6` allowed to `192.0.2.20` port `443/tcp`, nothing else). Every client keeps a fixed VPN IP via `ifconfig-push`.

### Known limits and warnings

- **Client-to-client traffic.** A limited client cannot reach other VPN clients, but this relies on OpenVPN's `client-to-client` being off, so VPN-to-VPN traffic passes through the kernel firewall. If `client-to-client` is on in `server.conf`, the tool warns that the firewall cannot see that traffic. Full-access clients keep whatever reachability your existing rules give them.
- **IPv6.** Rules cover IPv4 only. If the server forwards IPv6 to VPN clients, limited profiles are not restricted over IPv6; the tool warns when it detects this.
- The tool does not manage server-wide OpenVPN settings (port, protocol, cipher, DNS).

## License

MIT, see [LICENSE](LICENSE).
