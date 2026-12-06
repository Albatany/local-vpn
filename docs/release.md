# Releasing georotate

These commands are **prepared, not executed**. Publishing happens only after
the maintainer reviews and approves each step.

## 1. Pre-flight

```bash
gofmt -l .                # prints nothing
go vet ./... && GOOS=linux go vet ./... && GOOS=windows go vet ./...
go test ./...
GEOROTATE_LIVE=1 go test -run Live -v .   # optional, read-only
```

Update `CHANGELOG.md` (move items from "unreleased" to the version and date)
and `docs/testing.md`.

## 2. Push to the GitHub repository (first time)

The repository is `Albatany/local-vpn`. It uses the **SHA-256** object
format, so a local clone must be SHA-256 too (`git clone` handles this).

```bash
git remote add origin https://github.com/Albatany/local-vpn.git
git push -u origin main
```

Then, in the repository settings:
- enable **Private vulnerability reporting** (Security tab);
- enable **Dependabot alerts**.

## 3. Tag a release

```bash
git tag -a v0.1.0 -m "georotate v0.1.0"
git push origin v0.1.0
```

The `Release` workflow:
1. runs the tests;
2. builds `windows/amd64`, `windows/arm64`, `linux/amd64` and `linux/arm64`;
3. writes `SHA256SUMS`;
4. creates a **draft** release with all files.

## 4. Publish

Open the draft on GitHub, check the assets and checksums, edit the notes from
`CHANGELOG.md`, then click **Publish release**.

To verify an asset locally:

```bash
gh release download v0.1.0 --pattern 'SHA256SUMS' --pattern 'georotate_0.1.0_linux_amd64'
sha256sum -c SHA256SUMS --ignore-missing
```
