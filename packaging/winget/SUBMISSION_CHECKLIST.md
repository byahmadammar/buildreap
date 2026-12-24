# WinGet Submission Checklist — `byahmadammar.BuildReap`

Use this checklist before opening or updating a pull request in [`microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs) for **BuildReap v1.1.0**.

Target path inside `microsoft/winget-pkgs`:

```text
manifests/b/byahmadammar/BuildReap/1.1.0/
  ├── byahmadammar.BuildReap.yaml
  ├── byahmadammar.BuildReap.installer.yaml
  └── byahmadammar.BuildReap.locale.en-US.yaml
```

---

## 1. Release & Asset Prerequisites

- [ ] GitHub release `v1.1.0` is published and publicly accessible at `https://github.com/byahmadammar/buildreap/releases/tag/v1.1.0`.
- [ ] `BuildReap-v1.1.0-win-x64-Portable.zip` and `BuildReap-v1.1.0-win-x64-Portable.zip.sha256` are attached to the release and downloadable over HTTPS without authentication.
- [ ] All three local manifests under `packaging/winget/` are updated to `PackageVersion: 1.1.0`:
  - `byahmadammar.BuildReap.yaml`: `PackageIdentifier: byahmadammar.BuildReap`, `PackageVersion: 1.1.0`, `ManifestType: version`.
  - `byahmadammar.BuildReap.installer.yaml`: `InstallerType: zip`, `NestedInstallerType: portable`, `RelativeFilePath: BuildReap-v1.1.0-Portable\buildreap.exe`, `PortableCommandAlias: buildreap`, `Architecture: x64`, updated `InstallerUrl` and uppercase `InstallerSha256`.
  - `byahmadammar.BuildReap.locale.en-US.yaml`: `PackageVersion: 1.1.0`, `ReleaseNotesUrl: https://github.com/byahmadammar/buildreap/releases/tag/v1.1.0`.
- [ ] All three YAML files are saved as **UTF-8 without BOM** and use valid schema `ManifestVersion` headers.
- [ ] Microsoft Defender scan passed with 0 threats on both `buildreap.exe` and `BuildReap-v1.1.0-win-x64-Portable.zip`.

---

## 2. Live Download & SHA-256 Parity Verification

Download the **published** GitHub Release archive (not only a local staging file) and verify exact SHA-256 parity across the release ZIP, `.sha256` sidecar, Scoop manifest, and WinGet installer manifest:

```powershell
$Version = '1.1.0'
$ZipUrl  = "https://github.com/byahmadammar/buildreap/releases/download/v$Version/BuildReap-v$Version-win-x64-Portable.zip"
$TmpZip  = Join-Path $env:TEMP "BuildReap-v$Version-win-x64-Portable.zip"

Invoke-WebRequest -Uri $ZipUrl -OutFile $TmpZip -UseBasicParsing
$LiveShaUpper = (Get-FileHash -LiteralPath $TmpZip -Algorithm SHA256).Hash.ToUpperInvariant()
$LiveShaLower = $LiveShaUpper.ToLowerInvariant()

$InstallerYaml = Get-Content -LiteralPath '.\packaging\winget\byahmadammar.BuildReap.installer.yaml' -Raw
$ScoopJson     = Get-Content -LiteralPath '.\packaging\buildreap.json' -Raw | ConvertFrom-Json

Write-Host "Live GitHub ZIP SHA-256: $LiveShaUpper"
Write-Host "WinGet manifest matches: $($InstallerYaml -match [regex]::Escape($LiveShaUpper))"
Write-Host "Scoop manifest matches:  $($ScoopJson.hash.ToLowerInvariant() -eq $LiveShaLower)"
```

Verify every check returns `True`:
- [ ] `LiveShaUpper` matches `InstallerSha256` in `packaging/winget/byahmadammar.BuildReap.installer.yaml`.
- [ ] `LiveShaLower` matches `BuildReap-v1.1.0-win-x64-Portable.zip.sha256` and `packaging/buildreap.json`.
- [ ] Extracting the downloaded ZIP contains `BuildReap-v1.1.0-Portable\buildreap.exe` at the exact `RelativeFilePath` declared in the installer manifest.

---

## 3. Local `winget` Manifest Validation & Test Install

Run validation against the local manifest directory:

```powershell
winget validate --manifest .\packaging\winget\
```

- [ ] `winget validate --manifest .\packaging\winget\` reports `Manifest validation succeeded.` with zero errors or warnings.

Test installation from the local manifest (recommended inside **Windows Sandbox** or a clean test VM):

```powershell
# One-time setting required for --manifest local installs (elevated PowerShell):
winget settings --enable LocalManifestFiles

# Install directly from the local manifest directory:
winget install --manifest .\packaging\winget\

# Verify portable command shim and runtime:
buildreap --version
buildreap doctor --json

# Verify clean uninstall:
winget uninstall --id byahmadammar.BuildReap
```

- [ ] `winget install --manifest .\packaging\winget\` installs cleanly with no unexpected prompts or errors.
- [ ] `buildreap --version` outputs `1.1.0` and `buildreap doctor` succeeds.
- [ ] `winget uninstall --id byahmadammar.BuildReap` cleanly removes the package and command shim.

---

## 4. Prepare & Open the `microsoft/winget-pkgs` Pull Request

You can submit via `wingetcreate` or a standard GitHub fork/branch PR.

### Manual Fork & Branch Flow

1. Fork [`microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs) and sync `master` / `main`.
2. Create a dedicated branch:
   ```powershell
   git checkout -b byahmadammar.BuildReap-1.1.0
   ```
3. Copy the three validated YAML files into:
   ```text
   manifests/b/byahmadammar/BuildReap/1.1.0/
   ```
4. Confirm `git status` shows **only** the three files under `manifests/b/byahmadammar/BuildReap/1.1.0/`.
5. Commit and push to your fork, then open a PR against `microsoft/winget-pkgs`.

### PR Title Format

- **First-ever package submission:**
  ```text
  New package: byahmadammar.BuildReap version 1.1.0
  ```
- **Version update (if `byahmadammar.BuildReap` is already merged):**
  ```text
  New version: byahmadammar.BuildReap version 1.1.0
  ```

### PR Checklist (in `microsoft/winget-pkgs`)

- [ ] Confirm you have not opened a duplicate PR for `byahmadammar.BuildReap` `1.1.0`.
- [ ] Sign the Microsoft CLA bot prompt if this is your first PR to `microsoft/winget-pkgs`.
- [ ] Fill out the `microsoft/winget-pkgs` PR template checkboxes (`winget validate`, `winget install`, tested locally).
- [ ] Wait for all automated `winget-pkgs` validation pipelines (schema check, URL fetch, SHA-256 check, SmartScreen / Defender verification, sandboxed install test) to turn green.

---

## 5. Post-Merge Verification

After the PR is merged and the WinGet CDN index refreshes:

```powershell
winget source update
winget show byahmadammar.BuildReap
winget install --id byahmadammar.BuildReap --exact
```

- [ ] `winget show byahmadammar.BuildReap` displays version `1.1.0` and matching metadata.
- [ ] `winget install --id byahmadammar.BuildReap --exact` succeeds from the official WinGet source.
