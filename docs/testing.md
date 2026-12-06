# Testing record

Every result is filed under exactly one bucket. Nothing here is estimated or
assumed: if a test was not run, it is listed under **not yet possible**.

- **Real**: run on real hardware against real services.
- **Simulated**: automated tests with fakes. These are not a substitute for
  real networking.
- **Failed**: run and did not pass.
- **Not yet possible**: blocked by missing infrastructure. The reason is given.

Last updated: 2026-12-06 · version 0.1.1 · environments: Windows 11
(amd64, Ethernet), WireGuard for Windows 1.1.1 (wg.exe 1.0.20260223),
Go 1.27.3 (windows/386 toolchain).

## Real (read-only: no network settings were changed)

| Test | Result |
|---|---|
| Parse the live Mullvad relay list (`GEOROTATE_LIVE=1 TestLiveRelayAPI`) | Pass: 556 valid relays, 492 active, gateway 10.64.0.1, port ranges parsed |
| Radius accuracy against live data, Jambi (-1.6101, 103.6131) | 50 km: 0 nodes · 500 km: 6 (Singapore, 323–324 km) · 1000 km: 10 (+ Kuala Lumpur 569 km, Jakarta 623 km) |
| Live verification service (`TestLiveVerify`) on an unprotected connection | Pass. Correctly reported ipv4=fail (not Mullvad), ipv6=blocked (no IPv6 on this network), dns=leak (ISP resolver) |
| Verification speed | Sequential: 43 s. After switching to concurrent checks: 5.8 s |
| ICMP latency to relays (system ping) | Singapore relays answered in 17–19 ms |
| Binary smoke run, unelevated, data dir in a temp folder | `version`, `nodes`, `status`, `doctor`, `start --dry-run`: correct output. `--radius 1.000` was rejected (exit 2). Unelevated `start` was refused before any change (exit 1) |
| Cross-compilation | windows/amd64, windows/arm64, linux/amd64, linux/arm64 all build (`CGO_ENABLED=0`). Binary size 7.9 MB |
| Watcher resource use: real process, **simulated session** (auto mode, next rotation in 1 h, no tunnel) | Working set 10.0–10.2 MB. CPU 0 ms over 32 s (below the timer resolution). Exited by itself 3.9 s after the session was ended |

## Real (network-changing, harmless tunnel)

`TestRealWindowsInertTunnel` (opt-in: `GEOROTATE_REAL_WINDOWS=1`, elevated)
installs a real WireGuard tunnel service that routes only 192.0.2.0/24
(TEST-NET-1) with no DNS and no default route, so it cannot carry or leak
traffic. It ran with a local dead-man switch armed (removes the tunnel after
5 minutes unless cancelled; it did not need to fire). Routes, DNS servers and
adapters were snapshotted before and compared after: identical.

| Test | Result |
|---|---|
| Folder security: take back a user-owned folder, `EnsureSecretDir`, `doctor` checks | Pass after a fix (see **Failed**). Folder and files owned by Administrators; secret folder and config file readable by SYSTEM and Administrators only |
| `wireguard /installtunnelservice` from the secured config path | Pass. Service running in 2.4 s |
| H4: `--persist session` gives a Manual start type | Pass |
| H1: live `wg.exe set` / `show` on a running tunnel (add peer, widen allowed-ips, remove peer, read latest-handshakes) | Pass |
| Failed rotation to an unreachable node | Pass. `ErrHandshakeTimeout` after 3 s; new peer removed, old peer unchanged |
| Machine stays online with the tunnel up and after peer changes | Pass (TCP to 1.1.1.1:443 and DNS lookup) |
| `restore` (real platform) | Pass. Service removed, no leftovers, session reset |

## Real (Mullvad relays, account without paid time)

The real `georotate` CLI (amd64), elevated, real data folder
(`%ProgramData%\georotate`), a real Mullvad WireGuard config, and a local
dead-man switch (150 s; not needed). A probe tried TCP to 1.1.1.1:443 every
250 ms and recorded the tunnel service state. Default routes (IPv4/IPv6),
DNS servers (IPv4/IPv6) and adapters were identical before and after.

| Test | Result |
|---|---|
| `config import` of a real Mullvad config; then `doctor` | Pass. Identity saved; all doctor checks green, including folder owner and secret ACL on the real `%ProgramData%` |
| `config import --dry-run` of the real Mullvad `.zip` (2 Jakarta configs), unelevated | Pass. "the config is valid; nothing was saved" (added in this round, see below) |
| H6: `nodes --center Jambi --radius 1000` elevated (raw ICMP) | Pass. 10 nodes (Singapore 323 km, Kuala Lumpur 569 km, Jakarta 623 km), latency 16–35 ms |
| `start --center Jambi --radius 1000` | Tunnel installed with the kill switch; no handshake from `sg-sin-wg-001` within 10 s; tunnel removed and the normal connection was back (exit 1). Consistent with the account having no paid time. Not ruled out: UDP 51820 blocked on this network |
| Kill switch while the exit node does not answer | Pass. 0 of 12 connections got out while the tunnel service was running (8.6 s). 3 connections passed during `StartPending`, before the tunnel existed (same as not connected). 114 of 114 passed outside the test window |
| `verify` after the failed start | Correct: not connected, real IP, IPv6 blocked (no IPv6 egress), DNS via the ISP |
| `restore`, `status` | Pass. Nothing left over |

UX findings from this run, fixed with tests watched failing first:
- The handshake hint named only a blocked port; it now also names an account
  without time (`TestStartHandshakeFailureNamesLikelyCauses`).
- Mullvad hands out a `.zip`; `config import` now reads it
  (`TestConfigImportAcceptsMullvadZip`) and accepts `--dry-run`, which was
  unreachable from the CLI before (`TestConfigImportDryRunValidatesUnelevated`).

## Real (Proton VPN Free, one free server)

The real `georotate` CLI (amd64), elevated, real `%ProgramData%\georotate`,
the maintainer's real Proton VPN Free config (`NL-FREE#223`), a local
dead-man switch (180 s; not needed), and network snapshots before and after
(identical). A probe tried TCP to 1.1.1.1:443 every 250 ms.

| Test | Result |
|---|---|
| `config import --dry-run`, `config import` of the real Proton folder | Pass. `NL-FREE#223 · ≈ Rotterdam, NL · 185.132.133.79:51820`; keys saved administrator-only |
| `config show`, `doctor` | Pass. `provider auto · in use: pool`; `Exit nodes: pool · 1 server(s)`; all checks green |
| `nodes --center Amsterdam --radius 500` elevated | Pass. 1 node, 57 km, 185 ms |
| `start --center Amsterdam --radius 500` | **Pass: the IP changed.** Handshake 1.0–2.2 s; exit 185.132.133.110 (Naaldwijk, NL), verified as not the real IP. The exit IP differs from the endpoint IP |
| `verify` (elevated) | **Pass.** IPv4 = the session's exit; IPv6 blocked (no IPv6 egress); DNS: 6 resolvers, all WorldStream B.V., the exit's organization (H10 holds for this server) |
| `rotate` with one server | Correct: "Kept NL-FREE#223: there is no other exit node" |
| **Kill switch, peer removed** (`wg set georotate peer … remove`) | **Pass. 0 of 11 connections got out.** |
| `stop`, `restore`, `status` | Pass. Normal connection back (11 of 11); nothing left over |

Findings fixed with tests watched failing first: the exit check right after
the handshake failed once, so no exit was recorded. It now retries
(`TestStartPoolRetriesExitCheck`), and an elevated `verify` adopts a missing
exit only when it is provably not the real IP
(`TestVerifyPoolAdoptsExitWhenMissing`).

## Real (Proton VPN Free, rotation and auto mode)

Four more real free configs (`SG-FREE#3`, `SG-FREE#24`, `JP-FREE#21`,
`US-FREE#33`), each with **its own private key**. A free account could pick
specific free servers (H7). Center Jambi, radius 500 km: the two Singapore
servers, 322 km. Same setup as above (elevated, real data folder, dead-man,
snapshots identical afterwards).

| Test | Result |
|---|---|
| Manual `rotate` SG-FREE#3 → SG-FREE#24 → SG-FREE#3 | **Pass.** Handshake 0.1 s each; exit 149.50.211.140 → 134.82.69.31 → 149.50.211.140. Exactly 1 peer after each switch; 0 temporary key files left |
| H8: live private-key change on Windows (`wg.exe set … private-key`) | **Pass** (the key differs on every config) |
| H9: Proton's one-device limit during a sequential switch | **Pass** (switching back and forth worked) |
| Leak probe during rotation: public IP every 500 ms from am.i.mullvad.net, compared in memory with the real IP | **Pass. 0 of 53 samples showed the real IP.** One request per rotation failed (the in-flight HTTPS request, as documented: existing connections break) |
| Downtime: new TCP connections every ~150 ms | **304 of 304 succeeded**: no gap measurable at this resolution (WireGuard queues packets during the 0.1 s handshake) |
| `verify` after each switch | Pass. DNS organization matched the exit on both servers (Datacamp Limited; Proton AG) (H10) |
| Auto mode (`--mode auto --interval 5m`), harness exits right after `start` (like closing the terminal) | **Pass.** The watcher survived (H5), rotated on schedule twice (14:59:36, 15:04:38), CPU 0.17 s and 18 MB after 6 minutes |
| Unelevated `status` and `verify` during the session | Pass (positive match with the session's exit) |
| Dead-man rollback path (the stop prompt was declined) | Pass. Tunnel removed on schedule at 15:06:30; the watcher noticed at its next scheduled rotation (15:09:39), ended the session and exited; network identical to before |

Findings: the first exit check after the first switch still failed after
three attempts (new requests failed for ~2–3 s); retries are now five
(`TestStartPoolRetriesExitCheck` extended, watched failing first). The
watcher notices a tunnel removed from outside only at its next scheduled
rotation (up to one interval); `status` reports the ended session meanwhile.

## Real (Debian 13, Wi-Fi, Proton VPN Free)

The maintainer's laptop: Debian 13 (trixie), kernel 6.12, amd64, **Wi-Fi**
(`wlo1`), NetworkManager. Driven over SSH with a dedicated key. The test
ran as a detached `systemd-run` unit (the kill switch drops LAN traffic,
SSH included), with a local rollback timer (8 min; disarmed at the end).
georotate was installed exactly as the README says, from the v0.1.0 release
(checksum OK). Dependencies were installed with
`apt install wireguard-tools iptables openresolv` (iptables 1.8.11, nf_tables
backend; wireguard-tools 1.0.20210914).

| Test | Result |
|---|---|
| `doctor`, `config import --dry-run`, `config import` (4 real Proton configs) | Pass |
| `nodes --center Jambi --radius 1000` as root (raw ICMP) | Pass. SG-FREE#3 34 ms, SG-FREE#24 28 ms |
| `start --mode manual --center Jambi --radius 500` | **Pass: the IP changed.** Handshake 1.0 s; exit verified as not the real IP |
| Linux kill switch while connected | Rules present (1 iptables, 1 ip6tables); `resolv.conf` → `nameserver 10.2.0.1` (openresolv) |
| `verify` | Pass (IPv4 = exit; IPv6 blocked; DNS organization = exit's) |
| Two rotations | **Pass.** Handshake 0.3 s; exit verified at once; 1 peer after each |
| Leak probe during rotation (public IP every 500 ms vs the real IP in memory) | **Pass. 0 of 17, then 0 of 18 samples showed the real IP** |
| Kill switch, peer removed | **Pass. 0 of 11 connections got out; DNS blocked** |
| `stop`, `restore`, `status` (shows `Wi-Fi (wlo1)`) | Pass; 0 temporary key files left |
| Network before/after (default routes, resolv.conf, iptables/ip6tables OUTPUT, ip rules, interface) | First run: **differed** (see Failed). After the fix: **identical** |

Findings fixed (tests watched failing first): leftover wg-quick policy rules
(`TestSweepPolicyRulesRemovesOnlyDeadRules`; proven on the laptop: v0.1.0
`restore` said "none found", the fixed build removed 4 rules), and `doctor`
on a fresh install now names the free Proton route
(`TestDoctorFreshInstallSuggestsProton`).

## Simulated (automated, `go test ./...`: 93 pass, 0 fail, 3 opt-in tests skipped)

| Area | Tests |
|---|---|
| Geography | `TestHaversine` (London–Paris 343.6 km, Jambi–Singapore 324 km, antipode, same point), `TestParseCoords`, `TestParseRadius` (incl. rejecting "1.000" and "1,000"), `TestLookupCity` ("Jambi" resolves to Jambi City, ID) |
| Relay list | `TestParseRelays` (drops a bad key and an injected hostname, keeps inactive relays as inactive), `TestLoadRelaysCache` (24 h cache, offline fallback) |
| Selection | `TestInRadius`, `TestChooseExclusionsAndRelaxation` (current, failed and recent IPs; single-node note), `TestChooseLatency` |
| Config | `TestParseMullvadConf` (scripts dropped, non-Mullvad peer rejected), `TestRenderConf` (Windows kill switch on/off, Linux iptables rules, LAN rules, redaction) |
| State | `TestSettingsValidate`, `TestStateRoundTripAndCorruption`, `TestLock`, `TestExampleConfigValid` |
| Rotation | `TestSwapPeerSuccess` (exact `wg set` order), `TestSwapPeerTimeoutRollsBack` (traffic never moved on failure) |
| CLI | `TestStartValidationBeforeElevation`, `TestStartNoNodesInRadius`, `TestStartRotateStopLifecycle`, `TestCenterAutoRefusedWhileConnected`, `TestRestoreWithCorruptState`, `TestDryRunChangesNothing`, `TestStatusShowsSession` |
| Auto mode | `TestDecide`, `TestBackoff`, `TestPauseResumeEditState`, `TestAutoRotateSingleNodeAdvancesSchedule`, `TestLogCap` |
| Verification | `TestVerifyStatuses` (leak detection), `TestVerifyRunsChecksConcurrently`, `TestTriggerDNS`, `TestICMPChecksumRFC1071` |
| Terminal | `TestStatusLayout`, `TestStepMarkersAndClean` (terminal-escape stripping), `TestMenu`, `TestNetworkLabel`, `TestWizardBasic`, `TestWizardKillSwitchOffNeedsConfirmation`, `TestInteractiveQuitsOnEOF` |

| Review regressions | `TestWriteAtomicIgnoresPlantedTemp`, `TestRelayCacheIsRevalidated`, `TestParseRelaysDropsControlCharsInText`, `TestLoadRelaysDoesNotCreateDataDir`, `TestLockHeldReadOnlyProbe`, `TestChooseFallsBackWhenLatencyUnmeasurable`, `TestVerifyRejectsInvalidIP`, `TestVerifyConfigFailureIsNotNoLeak`, `TestStartNonMullvadExitIsNotStored`, `TestVerifyFailuresAreNotPasses`, `TestRestoreIncompleteOnFailure`, `TestFailedStartSweepsLeftovers`, `TestStartWarnsSingleNode`, `TestStaleSessionAfterReboot`, `TestHostPlatformFullyWired`, `TestStartHandshakeFailureNamesLikelyCauses`, `TestConfigImportAcceptsMullvadZip`, `TestConfigImportDryRunValidatesUnelevated`, plus Windows-only `TestChildProcessesHaveNoConsoleWindow`, `TestWireGuardDirPrefersNativeProgramFiles` and `TestInheritOnlyDACLResetsToInheritedACEs` |

Each regression test was watched failing before its fix.

The race detector is not available on the local windows/386 toolchain. CI
runs `go test -race` on Linux.

GitHub Actions ran the suite on `ubuntu-latest` (with `-race`),
`windows-latest` and a `debian:stable` container: all passed. These are unit
tests on real Linux, not real-network tests.

The Windows ownership/ACL code and service glue need an elevated process, so
the default suite does not reach them; `TestRealWindowsInertTunnel` does (see
above).

## Failed

| Test | What happened | Status |
|---|---|---|
| First elevated run of `TestRealWindowsInertTunnel` | `secureDir` panicked: `windows.ACLFromEntries(nil, nil)` dereferences the NULL ACL that `SetEntriesInAcl` returns for zero entries. Every elevated command (`start`, `rotate`, `stop`, `restore`) would have crashed on Windows. No network change had happened yet | Fixed: the empty DACL now comes from SDDL `D:` (never nil). Regression test `TestInheritOnlyDACLResetsToInheritedACEs` watched failing, then passing; the real test then passed |
| First Proton kill-switch probe: endpoint repointed to 192.0.2.1 | 23 of 23 connections succeeded. **Invalid test, not a leak**: WireGuard roaming restores a peer's endpoint from the next authenticated packet. On the rerun the endpoint read back as the real server 140 ms after the change, and the probe again succeeded through the tunnel | Replaced by removing the peer: 0 of 11 got out (see above) |
| First Debian run: network before/after | wg-quick policy rules (`suppress_prefixlength 0`, `not fwmark 0xca6c lookup 51820`, IPv4 and IPv6) remained after `stop`/`restore`: wg-quick deletes them only while a peer with a /0 route exists, and the kill-switch test had removed the peer. Harmless (their table was empty; DNS and internet worked), but `restore` said "none found" | Fixed: `restore` removes rules whose routing table is empty, never a live tunnel's. Rerun: identical |
| First Proton `start`: exit check | "could not reach the check service" right after the handshake; no exit recorded, so `verify` said unverified | Fixed: retry + elevated adoption (see above); the rerun verified the exit at connect |

## Not yet possible

| Test | Blocker |
|---|---|
| Everything through Mullvad (IP change, Mullvad pre-handshake rotation, H2/H3) | The Mullvad account has no paid time; the maintainer will not pay |
| Session across a reboot (`--persist reboot`), watcher after a reboot | Not run: rebooting the development machine was out of scope |
| IPv6 leak test with a real IPv6 path | The dev network has no IPv6 egress, so only the "blocked" state can be observed here |
| Public Wi-Fi with a captive portal, phone hotspot, switching networks while connected | Not run yet (home Ethernet and home Wi-Fi passed) |

## Manual checklist: Windows real test

Run in an elevated terminal. Stop at the first unexpected result and run
`georotate restore`.

1. Rollback ready: `georotate restore --dry-run` works. The manual fallback
   `wireguard /uninstalltunnelservice georotate` is noted.
2. Snapshot: `route print > before-routes.txt`,
   `Get-DnsClientServerAddress > before-dns.txt`.
3. `georotate doctor`, `config import <file>`, `nodes`, `start --dry-run`.
4. `georotate start`, then `georotate verify`: IPv4 pass, DNS pass, IPv6
   pass or blocked. Record the exit IP.
5. Close the terminal and open a new one. `georotate status` still shows
   Connected (H5/H4).
6. `georotate rotate` three times. Time the switch with a loop that requests
   `https://am.i.mullvad.net/json` every 100 ms. The real IP must never appear
   (H1–H3).
7. `georotate start --mode auto --interval 30s` (after `stop`): watch 3
   rotations, then `pause`, then `resume --interval 1m`. Sample the watcher
   with `Get-Process georotate`.
8. Kill switch: `wg set georotate peer <current key> endpoint 192.0.2.1:51820`.
   Requests must fail rather than reveal the real IP. Then `georotate rotate`
   to recover.
9. `georotate stop`, then `georotate restore`. Compare against the snapshots.
   `georotate verify` shows your real IP (`mullvad_exit_ip=false`).

## Manual checklist: Debian

Same steps with `sudo`, plus:

- `ip rule`
- `iptables -S OUTPUT | grep georotate` (rules present while connected, gone
  after `stop`)
- `resolvectl status` or `cat /etc/resolv.conf` (only 10.64.0.1 while connected)

## Manual checklist: network types

On Wi-Fi, public Wi-Fi with a captive portal, and a phone hotspot:

1. Connect.
2. Switch networks while connected: the tunnel should recover by itself
   (WireGuard roaming).
3. Confirm the captive-portal flow: `stop`, log in, `start`.
