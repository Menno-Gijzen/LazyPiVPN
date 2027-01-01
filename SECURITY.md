# Security policy

lazypivpn runs as root on a VPN server and changes firewall rules, so security reports are very welcome.

## Reporting a vulnerability

Please do **not** open a public issue. Report it privately instead:

1. Go to [Report a vulnerability](https://github.com/Menno-Gijzen/LazyPiVPN/security/advisories/new).
2. Describe what goes wrong, how to reproduce it, and your lazypivpn, PiVPN and OpenVPN versions.
3. Leave out real keys, `.ovpn` files, public IP addresses and client names.

This is a one-person project. I aim to reply within a week, and I will credit you in the release notes if you like.

## Supported versions

Only the [latest release](https://github.com/Menno-Gijzen/LazyPiVPN/releases/latest) gets security fixes.

## What counts

Examples of what I want to hear about:

- a limited profile that can reach more than its targets
- a revoked profile that can still connect while lazypivpn says it is revoked
- a way to run commands or inject firewall rules through a profile name, config value or log line
- private keys or secrets ending up in logs, backups or other readable files

Already documented, so not a vulnerability by itself:

- the limits listed under "Known limits" in the [README](README.md#safety), such as IPv6 and `client-to-client`
- anyone who may run lazypivpn through `sudo` has full root access

Problems in PiVPN, OpenVPN or easy-rsa themselves belong with those projects.
