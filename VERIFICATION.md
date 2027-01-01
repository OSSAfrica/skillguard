# Release Verification Guide

This guide explains how to compare release archives with published checksums and
verify container signatures. A matching checksum confirms the downloaded bytes
match the published archive; it does not establish that software is malware-free
or notarized by Apple.

## macOS security alerts

If macOS blocks SkillGuard with an “Apple could not verify” warning, see the
[macOS first-run guide](docs/macos.md). Verify the release first, then decide
whether to approve this executable through Apple's Privacy & Security settings.
Homebrew tap trust, Git commit signatures and container signatures do not provide
Apple Developer ID signing or notarization for the macOS executable.

## Verifying Downloads

### Method 1: SHA-256 Checksum Verification

All SkillGuard releases include a `checksums.txt` file containing SHA-256 checksums of all artifacts.

#### Steps

1. **Download the release** from [GitHub Releases](https://github.com/OSSAfrica/skillguard/releases)

2. **Download checksums file**
   ```bash
   curl -sL https://github.com/OSSAfrica/skillguard/releases/download/v0.1.0/checksums.txt -o checksums.txt
   ```

3. **Verify your downloaded binary**
   ```bash
   # For Linux/macOS
   sha256sum -c checksums.txt

   # For macOS (alternative)
   shasum -a 256 -c checksums.txt

   # For Windows (PowerShell)
   Get-FileHash -Algorithm SHA256 skillguard.exe | Format-List
   ```

4. **Expected output**
   ```
   skillguard_0.1.0_darwin_arm64: OK
   skillguard_0.1.0_darwin_amd64: OK
   skillguard_0.1.0_linux_amd64: OK
   skillguard_0.1.0_linux_arm64: OK
   skillguard_0.1.0_windows_amd64.exe: OK
   ```

5. **Verify specific binary only**
   ```bash
   sha256sum skillguard_0.1.0_linux_amd64.tar.gz
   # Compare output with checksum in checksums.txt
   ```

### Method 2: Cosign Signature Verification

Container images are signed with [Sigstore Cosign](https://docs.sigstore.dev) keylessly during release: there is no
public key to fetch, so verification checks *who* signed instead, by matching the signing identity to this
repository's release workflow.

```bash
# Install Cosign
brew install cosign

# Verify the image was signed by SkillGuard's release workflow
cosign verify \
  --certificate-identity-regexp "^https://github\.com/OSSAfrica/skillguard/\.github/workflows/release\.yml@refs/" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/ossafrica/skillguard:latest
```

Both flags matter. `cosign verify` without an identity constraint tells you only that *something* signed the image,
not that SkillGuard did.

## Docker Image Verification

### Verify Chainguard Base Image

SkillGuard containers are built on Chainguard images which are signed and verified:

```bash
# Pull a pinned version rather than a moving tag
docker pull ghcr.io/ossafrica/skillguard:v0.1.0

# Resolve it to a digest and pin that in CI
docker inspect --format='{{index .RepoDigests 0}}' ghcr.io/ossafrica/skillguard:v0.1.0
```

Every release publishes an immutable version tag alongside `latest`. In CI, pin the version (or the digest) through
the action's `version` input:

```yaml
- uses: ossafrica/skillguard@a610c433170bafeed544902fc3853caa06a5fec4 # v0.17.1
  with:
    path: './skills'
    version: 'v0.1.0'
```

### Verify Image Provenance

Chainguard images include provenance attestations:

```bash
# Install Chainctl (Chainguard CLI)
brew install chainguard-dev/chainguard/chainctl

# Verify image provenance
chainctl images verify ghcr.io/ossafrica/skillguard:latest
```

## Security Best Practices

1. **Always verify checksums** before running downloaded binaries
2. **Prefer HTTPS downloads** - never use HTTP
3. **Check the release date** - be wary of very old releases
4. **Review release notes** - verify the changelog matches expected changes

## Reporting Issues

If you encounter verification failures:

1. Do NOT run the binary
2. Check if the issue is already reported at https://github.com/OSSAfrica/skillguard/issues
3. Report the issue with:
   - The exact error message
   - Your operating system
   - The release version you attempted to download

## Trust Chain

```
Source Code (GitHub)
       ↓
Build (GitHub Actions)
       ↓
Sign by digest (Cosign/Sigstore, keyless)
       ↓
Release (GitHub Releases + GHCR version tag)
       ↓
Verify (User - This Guide)
```

---

For more information on SkillGuard's security practices, see [SECURITY.md](SECURITY.md).
