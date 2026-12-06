# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] - unreleased

### Added
- Geographic exit-node selection: random Mullvad WireGuard relay inside a
  user-defined radius (Haversine) around a fixed center (`auto`, `initial`,
  offline city lookup, or coordinates). Empty radius is reported, never widened.
- Modes: session (default), manual, auto (with pause/resume and interval
  changes), custom (interactive wizard), plus stop and restore.
- Live rotation by WireGuard peer swap with pre-handshake, without tearing
  down the tunnel, DNS or kill switch.
- Kill switch, DNS and IPv6 leak protection via the official WireGuard tools;
  `--allow-lan`, `--port`, `--persist session|reboot`.
- `verify`: live IPv4, IPv6 and DNS leak test using Mullvad's check service.
- Detached watcher for auto rotation and `next` failover with exponential
  backoff and a degraded state instead of aggressive switching.
- `doctor`, `nodes`, `status`, `config import|set|show`, interactive menu,
  `--dry-run` for every network-changing command.
- `config import` accepts Mullvad's `.zip` download and `--dry-run`
  (validates without elevation, saves nothing).
- Windows (WireGuard for Windows service) and Debian (`wg-quick@` systemd unit).
