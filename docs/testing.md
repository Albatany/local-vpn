# Testing record

Every result is filed under exactly one bucket. Nothing here is estimated or
assumed: if a test was not run, it is listed under **not yet possible**.

- **Real**: run on real hardware against real services.
- **Simulated**: automated tests with fakes. These are not a substitute for
  real networking.
- **Failed**: run and did not pass.
- **Not yet possible**: blocked by missing infrastructure. The reason is given.

Last updated: 2026-12-06 · version 0.1.0-dev · environment: Windows 11
(amd64, Ethernet), Go 1.27.3 (windows/386 toolchain).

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

## Simulated (automated, `go test ./...`: 58 pass, 0 fail, 2 opt-in live tests skipped)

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

| Review regressions | `TestWriteAtomicIgnoresPlantedTemp`, `TestRelayCacheIsRevalidated`, `TestParseRelaysDropsControlCharsInText`, `TestLoadRelaysDoesNotCreateDataDir`, `TestLockHeldReadOnlyProbe`, `TestChooseFallsBackWhenLatencyUnmeasurable`, `TestVerifyRejectsInvalidIP`, `TestVerifyConfigFailureIsNotNoLeak`, `TestStartNonMullvadExitIsNotStored`, `TestVerifyFailuresAreNotPasses`, `TestRestoreIncompleteOnFailure`, `TestFailedStartSweepsLeftovers`, `TestStartWarnsSingleNode`, `TestStaleSessionAfterReboot`, `TestHostPlatformFullyWired`, plus Windows-only `TestChildProcessesHaveNoConsoleWindow` and `TestWireGuardDirPrefersNativeProgramFiles` |

Each regression test was watched failing before its fix.

The race detector is not available on the local windows/386 toolchain. CI
runs `go test -race` on Linux.

Not covered by automated tests: the Windows ownership/ACL code (`secureDir`,
which needs an elevated process) and the platform service glue. These are
checked by `georotate doctor` and in the real Windows test.

## Failed

None so far.

## Not yet possible

| Test | Blocker |
|---|---|
| Actual public IP change, exit-node connectivity, session persistence, manual and auto rotation, rotation downtime, kill switch, DNS/IPv6 leak while connected, network recovery, exit-node failure, unexpected termination | WireGuard for Windows is not installed on the dev machine, and no Mullvad account/config is available yet |
| Hypotheses H1–H6 (spec §7): live `wg.exe set`, WFP filters surviving peer changes, 10.64.0.1 pre-handshake, manual start type, watcher surviving terminal close, raw ICMP as admin | Same as above |
| IPv6 leak test with a real IPv6 path | The dev network has no IPv6 egress, so only the "blocked" state can be observed here |
| Debian real-network test | No Debian host, WSL or Docker on the dev machine. Covered by CI unit tests only |
| Wi-Fi, public Wi-Fi, hotspot, network switching | Dev machine is on Ethernet |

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
