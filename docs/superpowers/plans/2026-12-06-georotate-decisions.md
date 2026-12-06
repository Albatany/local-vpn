# georotate v0.1.0 — implementation decisions

Every deviation from the plan and every call made during implementation and the
final review, with what it costs if wrong. Generated from the execution ledger.

## Rulings

- - T2 uses writeAtomic before T5 defines it. Ruling: define writeAtomic in T2 (relays.go) and T5 reuses it — avoids a throwaway helper — cost if wrong: none (same signature).
- Task 2: Ruling: added opt-in TestLiveRelayAPI (GEOROTATE_LIVE=1) beyond plan — proves parser matches the real API (556 relays) — cost if wrong: none, skipped by default
- Task 3: Ruling: added .gitattributes (text=auto eol=lf) — git autocrlf was converting files to CRLF; LF keeps Go sources and shell snippets portable — cost if wrong: none
- Task 3: Ruling: prefer=latency combined with max-latency filters the pinged set by the limit before picking among the 3 fastest (plan treated them separately) — keeps both constraints honored — cost if wrong: minor
- Task 4: Ruling: plan's TestRenderConf used the same key as private and public key, which makes the redaction assertion unpassable; test uses a distinct fake private key (privKey) — cost if wrong: none
- Task 4: Ruling: DNS/AllowedIPs/Endpoint/PersistentKeepalive/MTU/ListenPort are regenerated, not reported as 'dropped' — the dropped list is for directives the user may care about (scripts, PresharedKey, Table) — cost if wrong: minor UX
- Task 4: Ruling: missing-key test fixture includes a [Peer] so it fails on the key check, not the peer check — cost if wrong: none
- Task 5: Ruling: go.mod go directive is 1.26.0, not 1.24 — golang.org/x/sys v0.50.0 requires it (go mod tidy); Go 1.26 is a supported release — cost if wrong: contributors on Go <1.26 must upgrade
- Task 5: Ruling: LoadConfig unmarshals over DefaultSettings so a partial config.json keeps defaults for missing keys — cost if wrong: none
- Task 6: Ruling: fancy (Unicode) stays on when stdout is not a terminal (UTF-8 file/pipe) and is off only for a Windows console without VT — matches spec fallback intent — cost if wrong: minor
- Task 7: Ruling: cross-compile 'go build' check deferred to Task 9 (package main has no main() yet); verified instead with GOOS=linux/amd64, linux/arm64, windows/amd64 go vet and a linux test-binary compile — cost if wrong: none, Task 9/12 build all targets
- Task 7: Ruling: platform_windows.go/platform_linux.go are OS glue (service manager, ACLs, systemd, iptables) with no unit tests; covered by the fake Platform in Task 9 and real tests in Task 13 — cost if wrong: OS-specific bugs surface only in real tests
- Task 8: Ruling: Verify runs IPv4, IPv6 and the 6 DNS leak requests concurrently (plan said sequential) — measured live: sequential took 43s, concurrent 5.8s; mirrors Mullvad's page (Promise.all); TestVerifyRunsChecksConcurrently RED(2.4s)->GREEN(0.3s) — cost if wrong: none
- Task 8: Ruling: IPv6 check timeout 5s (spec: 'short timeout'); on this network IPv6 connects hang until timeout — cost if wrong: a very slow IPv6 path reads as 'blocked' (no leak claimed)
- Task 8: Ruling: added TestICMPChecksumRFC1071 (RFC 1071 vector 0x220d) and opt-in TestLiveVerify — live result on unprotected network: ipv4=fail ipv6=blocked dns=leak (all correct) — cost if wrong: none
- Task 9: Ruling: TestDryRunChangesNothing asserts the private key (privKey) is absent, not sgKey — sgKey is a relay public key that legitimately appears (consistent with Task 4 ruling) — cost if wrong: none
- Task 9: Ruling: --dry-run works without elevation (it changes nothing); when the identity is unreadable it renders a placeholder that is redacted anyway — lets users preview safely — cost if wrong: none
- Task 9: Ruling: auto mode without --interval defaults to 5m (the recommended value) instead of failing validation — cost if wrong: user gets 5m rotations; printed in output
- Task 9: Ruling: start/rotate handshake failure at start removes the tunnel (user was unprotected before start, so restoring normal connectivity exposes nothing new); rotation failure keeps the current node — cost if wrong: none
- Task 9: Ruling: 'custom' returns a usage error until Task 11 wires the wizard; pause/resume dispatch added in Task 10 — cost if wrong: none (intermediate)
- Task 9: Ruling: verify exits 1 on leak/failure only while a session is active; disconnected verify is informational (exit 0) — cost if wrong: scripts checking a disconnected machine get 0
- Task 9: Ruling: config set center/radius also updates an active session (next rotation); other keys change defaults only — spec says changing center takes config set + rotate — cost if wrong: minor
- Task 9: Ruling: added networkLabel + TestNetworkLabel, nodes table header, aligned doctor columns after smoke-running the real binary — cost if wrong: none
- Task 10: Ruling: added TestAutoRotateSingleNodeAdvancesSchedule (not in plan) — with one node in radius a no-op rotate left NextRotation in the past, so the watcher would retry every 5s; fix pushes the schedule; proven RED by removing the fix, GREEN with it — cost if wrong: none
- Task 10: Ruling: any watcher rotation failure (auto or failover) increments FailStreak with backoff and pushes NextRotation to NextRetry; Degraded at 3 — spec forbids aggressive switching — cost if wrong: slower recovery (max 15 min)
- Task 10: Ruling: pause/resume/watcher live in watch.go (plan said commands.go) — keeps auto-mode code together — cost if wrong: none
- Task 11: Ruling: custom = full wizard whose Rotation menu picks session/manual/auto; the stored mode is one of those three (no separate 'custom' mode in state) — spec forbids duplicate modes — cost if wrong: status shows Session/Manual/Auto rather than 'Custom'
- Task 11: Ruling: added UI.eof + TestInteractiveQuitsOnEOF — Menu returns the default on EOF, which would loop the menu forever when stdin is piped/closed — cost if wrong: none
- Task 11: Ruling: --mode custom from the CLI runs the wizard when stdin is a TTY, else exit 2 (pass flags instead); cmdStart refactored into parse/validate + startWith so the menu reuses it — cost if wrong: none
- Task 11: Ruling: on Windows, answering yes to LAN access while the kill switch stays on keeps LAN blocked with a warning instead of failing validation — cost if wrong: minor UX
- Task 12: Ruling: actions pinned by commit SHA resolved via gh api (checkout v7.0.1 3d3c42e5…, setup-go v7.1.0 d8cbb804…); CI adds gofmt check and go test -race on Linux — cost if wrong: none
- Task 12: Ruling: README avoids unverified Mullvad claims (device limit, payment methods); price given as 'at the time of writing' with a pointer to mullvad.net — cost if wrong: none
- Task 12: Ruling: measured watcher resources with a real process on a simulated session (no tunnel): 10 MB working set, 0 ms CPU/32 s, exits 3.9 s after session end — recorded under Real with the 'simulated session' qualifier — cost if wrong: none
- Final: Ruling: M1 re-graded Important (spec §5.4.6 requires the single-node warning); fixed — TestStartWarnsSingleNode RED→GREEN — cost if wrong: none
- Final: Ruling: M3 re-graded Important (every reboot with default persist=session hit a misleading error); fixed for rotate/pause/resume/watcher — TestStaleSessionAfterReboot RED→GREEN — cost if wrong: none
- Final: Ruling: M10 re-graded Important (verify claimed 'IPv6 no leak' when untested); fixed with Report.CfgErr — TestVerifyConfigFailureIsNotNoLeak — cost if wrong: none
- Final: Ruling: added TestHostPlatformFullyWired after finding host Platform.EnsureDataDir nil on Windows (compiles, would panic) — proven RED by removing the field — cost if wrong: none
- Final: Ruling: TestAutoRotateSingleNodeAdvancesSchedule and TestPauseResumeEditState preconditions set fp.running=true (an active session has a running tunnel; the new stale-session check exposed the incomplete fixtures) — assertions unchanged — cost if wrong: none
- Final: Ruling: declined — Linux FORWARD (containers/VMs) not covered — spec mandates Mullvad's OUTPUT rule; documented in README limitations — cost if wrong: VM/container traffic may bypass
- Final: Ruling: declined — bidi/format chars not stripped by clean() — plan defines C0/C1 only; no injection risk — cost if wrong: confusing display with hostile API
- Final: Ruling: declined — IPv6 ULA not in Linux allow-lan — spec lists RFC1918/link-local/multicast — cost if wrong: IPv6 ULA LAN devices blocked
- Final: Ruling: declined — DHCP renewal/NDP under Linux REJECT — Mullvad's documented rule; rebind broadcasts use raw sockets — cost if wrong: lease issues on long sessions (to watch in Debian test)
- Final: Ruling: declined — console code page left at UTF-8 — spec requires UTF-8 output — cost if wrong: cosmetic
- Final: Ruling: declined — config.json radius_km 1.000 reads as 1 — JSON number semantics; start reports 'none within 1.0 km' — cost if wrong: none silent
- Final: Ruling: declined — hex floats/underscores in radius — never misreads as 1 km — cost if wrong: none
- Final: Ruling: declined — watcher retrying after external service removal — bounded by backoff; now also ends via stale-session check — cost if wrong: low
- Final: Ruling: declined — no dir fsync after rename — atomic rename meets spec — cost if wrong: last write may be lost on power loss
- Final: Ruling: declined — Windows rename-over-open-file sharing violations — unconfirmed without a real run; watch in Task 13 — cost if wrong: occasional SaveState error
- Publish: Ruling: module path is github.com/Albatany/local-vpn (the repository the maintainer created); the program, tunnel and service keep the name georotate — cost if wrong: `go install` would name the binary local-vpn, so the README documents `go build -o georotate`
- Publish: Ruling: history converted from SHA-1 to SHA-256 with git fast-export/fast-import because the GitHub repository uses SHA-256; commits, authors, dates and messages are unchanged, but the short hashes in "Task completion" below refer to the original SHA-1 history — cost if wrong: those hashes cannot be looked up

## Final review fixes

- I1 Windows data dir (owner+protected DACL via secureDir, children reset), exclusive temp files, cache re-validation, no dir creation by read-only commands — TestWriteAtomicIgnoresPlantedTemp, TestRelayCacheIsRevalidated, TestLoadRelaysDoesNotCreateDataDir RED→GREEN; secureDir itself is OS glue (needs elevation), checked by doctor — suite 58/58
- I2 non-Mullvad exit stored/reported as success — TestStartNonMullvadExitIsNotStored RED→GREEN, suite 58/58
- I3 verify DNS error/IPv6 untested treated as pass, failed check refreshing VerifiedAt — TestVerifyFailuresAreNotPasses, TestVerifyConfigFailureIsNotNoLeak RED→GREEN, suite 58/58
- I4 restore claiming success on failure (skips sweep when tunnel removal failed; prints manual fallback; exit 1) — TestRestoreIncompleteOnFailure RED→GREEN, suite 58/58
- I5 unelevated status always saw the watcher as alive (read-only lock probe) — TestLockHeldReadOnlyProbe RED→GREEN, suite 58/58
- I6 console windows from the detached watcher (CREATE_NO_WINDOW via newCmd) — TestChildProcessesHaveNoConsoleWindow RED→GREEN, suite 58/58
- I7 32-bit build could not find WireGuard (ProgramW6432 first) — TestWireGuardDirPrefersNativeProgramFiles RED→GREEN, suite 58/58
- I8 relay city/country control chars, invalid IPs from verify — TestParseRelaysDropsControlCharsInText, TestVerifyRejectsInvalidIP RED→GREEN, suite 58/58
- I9 failover impossible with latency prefs when the current node is dead (random fallback with note when nothing can be measured) — TestChooseFallsBackWhenLatencyUnmeasurable RED→GREEN, suite 58/58
- I10 failed start leaving a kill-switch rule (Down + Sweep + restore hint) — TestFailedStartSweepsLeftovers RED→GREEN, suite 58/58
- I11 + M13 doc claims (README 'Tested on Windows', 'never edits firewall', DoH advice, FORWARD limitation) — docs, no test

## Deferred minor findings (not fixed in v0.1.0)

- M2 rotate misreports when removing the old peer fails after traffic moved
- M4 Degraded never clears in session/manual mode with failover next
- M5 watcher can ignore a pause that lands between decide and lock
- M6 Linux PreDown -D lines not tolerant of already-removed rules (|| true)
- M7 execRunner has no timeout; a hung wg/systemctl holds the global lock
- M8 start with missing state but running tunnel can tear the tunnel down
- M9 validation order: --center checked after elevation; config set center unvalidated city; stop/restore elevation before no-op
- M11 elevated nodes pings sequentially (slow for large radii)
- M12 latency not recorded after rotation; doctor lacks watcher-liveness check

## Task completion

- Task 1: complete (commits 24ea1c5..f861fca, tests: go test ./... → ?   	github.com/Albatany/georotate/tools/gencities	[no test files])
- Task 2: complete (commits f861fca..f408d24, tests: go test . → ok  	github.com/Albatany/georotate	0.999s)
- Task 3: complete (commits f408d24..df13d37, tests: go test . → ok  	github.com/Albatany/georotate	0.994s)
- Task 4: complete (commits df13d37..de57b66, tests: go test . → ok  	github.com/Albatany/georotate	0.996s)
- Task 5: complete (commits de57b66..48e3e12, tests: go test . → ok  	github.com/Albatany/georotate	1.172s)
- Task 6: complete (commits 48e3e12..924344d, tests: go test . → ok  	github.com/Albatany/georotate	1.264s)
- Task 7: complete (commits 924344d..0aed195, tests: go test . → ok  	github.com/Albatany/georotate	1.206s)
- Task 8: complete (commits 0aed195..f7ca8ea, tests: go test . → ok  	github.com/Albatany/georotate	1.558s)
- Task 9: complete (commits f7ca8ea..2d60490, tests: go test ./... → ?   	github.com/Albatany/georotate/tools/gencities	[no test files])
- Task 10: complete (commits 2d60490..47d511d, tests: go test ./... → ?   	github.com/Albatany/georotate/tools/gencities	[no test files])
- Task 11: complete (commits 47d511d..8a87948, tests: go test ./... → ?   	github.com/Albatany/georotate/tools/gencities	[no test files])
- Task 12: complete (commits 8a87948..0823a6a, tests: go test ./... → ?   	github.com/Albatany/georotate/tools/gencities	[no test files])
- Task 13: Ruling: without a paid Mullvad account, tested the Windows glue with a harmless tunnel (TEST-NET-1 routes only, no DNS, no default route) under a local dead-man switch — cost if wrong: H2/H3/H5/H6 and the kill switch remain untested until a Mullvad config exists
- Task 13: Ruling: real Mullvad run with an unpaid account still tests import, doctor on real %ProgramData%, H6 and the kill switch during a failed handshake (probe every 250 ms); its 'no answer' is reported as consistent with no paid time, with a blocked UDP 51820 not ruled out — cost if wrong: misattributed cause in docs only
- Task 13: Ruling: added `config import` .zip support and `--dry-run` because the real Mullvad download was a .zip and the dry-run branch was unreachable — cost if wrong: ~40 lines of import code to maintain
- Task 13: partial — TestRealWindowsInertTunnel failed first (secureDir panic in windows.ACLFromEntries(nil, nil)), fixed with TestInheritOnlyDACLResetsToInheritedACEs RED→GREEN, then passed; suite 59/59, 3 opt-in skipped. Mullvad part waits for a paid account and a WireGuard config
