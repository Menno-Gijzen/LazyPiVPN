# Changelog

Notable changes per release. Versions follow [semantic versioning](https://semver.org); before 1.0, a minor version can change behavior.

## v0.4.0 - 2027-01-02

Updating is recommended if you use limited profiles, especially on a fresh PiVPN or together with Docker.

### Added

- Restore a missing `.ovpn` file with `o`. The profile keeps its certificate, VPN IP and limits.
- Optional password when adding a profile, so a copied `.ovpn` file is not enough to connect.
- Expired profiles show as `expired`, and the list and details warn from 30 days before a certificate ends.

### Fixed

- Limited profiles work on a fresh PiVPN. Adding one was refused with "rules.v4 has no *filter table with COMMIT".
- Limits for published Docker ports now survive a reboot when Docker was installed after the firewall rules were saved. Press `F` when lazypivpn offers to update the saved rules.
- Pi-hole shows the right name for a profile after lazypivpn gives it another VPN IP, and a revoked profile's name is always removed. To correct the name of an existing limited profile, open `e` and confirm it.

## v0.3.0 - 2027-01-01

### Added

- `--demo` tries lazypivpn on a made-up server, without root or PiVPN.
- `--version` prints the version.
- Release binaries are built on GitHub and signed. See [Verify a download](https://github.com/Menno-Gijzen/LazyPiVPN#verify-a-download).

### Changed

- Built with Go 1.26.12.

## v0.2.0 - 2026-12-31

Updating is recommended if you use limited profiles. Afterwards, press `F` when lazypivpn offers to repair the limits.

### Added

- Disconnect one profile with `D`, after a one-time setup of OpenVPN's management socket.
- Mouse support.

### Fixed

- Limits now cut connections that were already open.
- A client whose VPN IP changed outside lazypivpn is marked `[NOT limited]` instead of limited, and `F` repairs it.
- Revokes are verified, because `pivpn revoke` can report success when it failed.
- The VPN interface is looked up instead of guessed.
- A warning appears when another firewall rule can accept VPN traffic before the limits.
- If adding a limited profile stops halfway, the error says what access the profile has and offers to revoke it.

## v0.1.1 - 2026-12-31

### Added

- Ready-made binaries for arm64, armv6 and amd64.
- `go install` works.

## v0.1.0 - 2026-12-30

First public release.
