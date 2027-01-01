# Contributing

Thanks for helping. Bug reports, ideas and pull requests are all welcome.

## Before you start

- **Bug or idea:** open an [issue](https://github.com/Menno-Gijzen/LazyPiVPN/issues/new/choose).
- **Security problem:** do not open an issue, see [SECURITY.md](SECURITY.md).
- **Larger change:** open an issue first, so you don't build something that won't be merged.

lazypivpn supports PiVPN with OpenVPN. WireGuard and plain OpenVPN servers are not supported yet.

## Run it without a server

You need the Go version from `go.mod`. You don't need a PiVPN server or root:

```sh
go run ./cmd/lazypivpn --fixture testdata/demo
```

This works on a temporary copy of a made-up server, and no real commands are run.

## Test against a real PiVPN

```sh
make e2e
```

This installs PiVPN in a container and drives the real lazypivpn there with key presses. Other containers are the devices and the home network behind the server, so it checks what a device can really reach: full and limited profiles, the firewall repair, disconnecting, restoring an `.ovpn`, a server restart, Docker on the same server (only its firewall rules are imitated), the client names for Pi-hole (with dnsmasq, which Pi-hole is built on, in its place) and revoking. It takes about 2 minutes and needs Docker 29 or newer. Your own firewall is not touched, and no container runs in privileged mode.

`KEEP=1 make e2e` leaves the containers running, so you can look around in them. `SRC=<folder> make e2e` tests another checkout, and runs with a different `RUN` (0 to 3) can go side by side. It does not cover a Raspberry Pi itself (ARM, Raspberry Pi OS) or phone apps.

## Before you open a pull request

```sh
gofmt -l .            # must print nothing
make test             # go test + go vet
go test -race ./...
```

CI runs the same checks and builds the release binaries.

- Keep one change per pull request, and add a test for it.
- For a visible change, add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
- Use only made-up names and documentation addresses in tests and screenshots: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `example.com`.

## Rules the code follows

The tool runs as root on someone's VPN server, so these matter more than features:

- Every change goes through a plan that the user sees and confirms first.
- Only the tool's own firewall chains are changed, apart from its jump rules and rules the user chose to take over.
- Certificates are created and revoked only through `pivpn`.
- Commands are run as an argument list, never through a shell.

## Where things are

| Path | What |
|---|---|
| `cmd/lazypivpn` | Start-up and flags |
| `internal/tui` | Screens, keys and mouse |
| `internal/core` | Snapshots, plans and applying them |
| `internal/access` | Firewall rules, fixed IPs, takeover |
| `internal/openvpn` | Reading OpenVPN's files and its management socket |
| `internal/backend` | PiVPN detection and commands |
| `internal/sys` | File and command access, plus the fake runner for the demo |

Contributions are released under the [MIT license](LICENSE).
