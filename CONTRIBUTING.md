# Contributing to georotate

Thanks for helping! georotate aims to stay **small, safe and boring**:
please read this before opening a pull request.

## Ground rules

- **English only** in code, identifiers, comments, CLI output, errors and docs.
- **No new dependencies** without discussion in an issue first. Today we use
  the Go standard library and `golang.org/x/sys`, nothing else.
- **No telemetry, analytics or tracking**, ever.
- **No custom crypto or network stack.** Networking changes are done by the
  official WireGuard tools; keep it that way.
- **Never commit secrets.** WireGuard configs are git-ignored except the fake
  fixtures in `testdata/` (marked `FAKE KEYS FOR TESTS`).

## Development

Requirements: Go 1.26+ (see `go.mod`). Development works on Windows and
Linux. The package uses build tags for both, so run vet for both targets:

```bash
gofmt -l .                       # must print nothing
go vet ./...
GOOS=linux go vet ./...
GOOS=windows go vet ./...
go test ./...
go test -race ./...              # Linux/macOS with cgo; not on windows/386
```

Opt-in tests against the live Mullvad APIs (read-only, change nothing):

```bash
GEOROTATE_LIVE=1 go test -run 'Live' -v .
```

Cross-compile all release targets:

```bash
for t in windows/amd64 windows/arm64 linux/amd64 linux/arm64; do
  GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go build -trimpath -o /dev/null . || exit 1
done
```

Rebuild the embedded city data (only when updating GeoNames):

```bash
go run ./tools/gencities path/to/cities15000.txt data/cities.tsv.gz
```

## Testing changes that touch the network

Unit tests use a fake platform and a fake `wg` runner; they never change
your network. For real tests:

1. Run `georotate start --dry-run` first.
2. Know your rollback: `georotate restore`, or the manual fallback in the
   README.
3. Record results honestly in `docs/testing.md` under **real**, **simulated**,
   **failed** or **not yet possible**.

## Pull requests

- One topic per PR, with tests that fail before the change and pass after.
- Update `README.md`, `CHANGELOG.md` and `docs/testing.md` when behavior changes.
- Keep CLI output consistent with the existing style: two-space margin,
  aligned labels, color only on state words, readable without color.
