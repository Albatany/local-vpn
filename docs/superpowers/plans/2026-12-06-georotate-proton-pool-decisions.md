# Config pool (Proton VPN Free): decisions and review record

Generated from the execution ledger of [2026-12-06-georotate-proton-pool.md](2026-12-06-georotate-proton-pool.md). Commit hashes are SHA-256 (short).

- Pre-flight: tasks share Relay/PoolEntry/State types; Task 3 consumes Task 1 PoolEntry.Relay() and Task 2 providerFor; no conflicts found
- Task 1: Ruling: baseline HMAC key in secret/baseline.key — spec §5.4 — cost if wrong: none
- Task 1: Ruling: test expected Amsterdam for NL, but embedded GeoNames ranks Rotterdam first (868k vs 742k); spec says most populous — test corrected — cost if wrong: approximate location ~57 km off, already labelled approximate
- Task 1: complete (commits 2366ac0..fca3a14, tests: go test ./... → ?   	github.com/Albatany/local-vpn/tools/gencities	[no test files])
- Task 2: complete (commits fca3a14..1901783, tests: go test ./... → ?   	github.com/Albatany/local-vpn/tools/gencities	[no test files])
- Task 3: complete (commits 1901783..1a71e2b, tests: go test ./... → ?   	github.com/Albatany/local-vpn/tools/gencities	[no test files])
- Task 4: complete (commits 1a71e2b..be06cad, tests: go test ./... → ?   	github.com/Albatany/local-vpn/tools/gencities	[no test files])
- Task 5: complete (commits be06cad..09719b8, tests: go test ./... → ?   	github.com/Albatany/local-vpn/tools/gencities	[no test files])
- Task 6: Ruling: real Proton run found the exit check failing right after the handshake; added retry + elevated adoption with TestStartPoolRetriesExitCheck and TestVerifyPoolAdoptsExitWhenMissing RED→GREEN — cost if wrong: up to 2 s extra on a failing check
- Final review: fresh reviewer (opus) — ready with fixes; 1 Important, 7 Minor, 5 declined
- Final: fixed #1 interactive menu bypassed the pool 5m floor — TestStartWithEnforcesPoolFloor RED→GREEN
- Final: fixed #2 (re-graded Important: silent no-LAN) Validate pool case shadowed allow-lan rule — TestValidatePoolKeepsOtherRules RED→GREEN
- Final: fixed #3 (re-graded Important: misleading "unchanged" + stray peer) switch removes every other peer, failed rollback reported, key files swept — TestSwitchPeerRemovesStrayPeersAndReportsFailedRollback, TestStopSweepsLeftoverKeyFiles RED→GREEN
- Final: fixed #4 exit in the real ISP refused — TestStartPoolRefusesExitInRealISP RED→GREEN
- Final: fixed #6 (re-graded Important: config injection) Address re-validated on load — TestPoolStorageSplit RED→GREEN
- Final: fixed #7 live switch requires same DNS — TestRotatePoolSkipsDifferentDNS RED→GREEN
- Final: fixed #8 pool import without api.mullvad.net; doctor relay cache only for Mullvad — TestPoolWorksWithoutMullvadAPI RED→GREEN
- Final: minor (deferred): #5 RecentIPs compares exit IPs with endpoint IPs, so A→B→A is possible on the pool (consecutive repeats are still excluded)
- Final: Ruling: H8/H9 untested — needs a second Proton config; a refused switch rolls back — cost if wrong: every pool rotation rolls back
- Final: Ruling: baseline taken while another VPN is up — README tells users to disconnect other VPN apps — cost if wrong: weaker leak labelling only
- Final: Ruling: UK vs GB code — UK is not a Proton Free country; --city covers it — cost if wrong: one import needs --city
- Final: Ruling: verify on a stale pool session after reboot reports leak/unverified — same as Mullvad behaviour — cost if wrong: alarming wording only
- Final: Ruling: doctor relay-cache check for pool users — fixed with #8
- Final: Ruling: TestStartPoolRetriesExitCheck fixture used the same organization for the baseline and the exit, which fix #4 rightly refuses; baseline now returns a distinct ISP — cost if wrong: none (fixture only). Process slip: 013be5e was pushed with this test red; fixed in the next commit
