# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-12-06

### Fixed
- Linux: `restore` removes wg-quick policy-routing rules left behind when a
  tunnel went down without a /0 peer (found on a real Debian 13 laptop).
  Only rules whose routing table is empty are removed.
- Linux: PreDown deletions no longer abort `wg-quick down` when another tool
  already removed a georotate rule (stop/restore could strand the tunnel).
- External commands (wg, wg-quick, systemctl, wireguard.exe) time out after
  2 minutes instead of hanging with the global lock held.
- `doctor` on a fresh install names the free Proton VPN route; `--help`
  names both exit-node sources.

### Tested
- Real Debian 13 (trixie) on Wi-Fi with Proton VPN Free: IP change, two
  rotations, kill switch (0 of 11 escaped with no peer), leak probe (0 real-IP
  samples), restore leaves the network identical.

## [0.1.0] - 2026-12-06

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
- **Free exit nodes: a config pool for Proton VPN Free.** Import WireGuard
  configs (files, zips, folders) from your own free Proton account;
  georotate places each server by its country code (or `--city`), rotates
  by switching key and peer in one `wg set`, and verifies by a positive
  match with the session's exit. `provider auto|mullvad|pool`,
  `config pool clear`. The real IP and ISP are stored only as a keyed hash.
- Windows (WireGuard for Windows service) and Debian (`wg-quick@` systemd unit).
