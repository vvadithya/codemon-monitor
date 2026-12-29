param(
    [switch]$NewKey
)

$ErrorActionPreference = "Stop"

# Ensure Go and GOPATH/bin are reachable in this session.
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    $env:PATH = "C:\Program Files\Go\bin;$env:USERPROFILE\go\bin;$env:PATH"
}
if (-not (Get-Command go-winres -ErrorAction SilentlyContinue)) {
    $env:PATH = "$env:USERPROFILE\go\bin;$env:PATH"
}

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root

try {
    $keyFile = Join-Path $root ".contest-key"
    $signKeyFile = Join-Path $root ".contest-sign.key"
    $needsNewKey = $NewKey -or (-not (Test-Path $keyFile)) -or (-not (Test-Path $signKeyFile))
    if (-not $needsNewKey) {
        $existingKey = (Get-Content -Path $keyFile -Raw).Trim()
        if ($existingKey -notmatch "^[0-9a-fA-F]{64}:[0-9a-fA-F]{64}$") {
            Write-Host "Existing .contest-key uses legacy unsigned format; upgrading to signed AES-256 + Ed25519 keypair..." -ForegroundColor Yellow
            $needsNewKey = $true
        }
    }
    if ($needsNewKey) {
        $env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
        & go run ./scripts/keygen.go
        if ($LASTEXITCODE -ne 0) { throw "keygen failed" }
    }

    $adminKey = (Get-Content -Path $keyFile -Raw).Trim()
    $parts = $adminKey.Split(":")
    if ($parts.Length -ne 2 -or $parts[0].Length -ne 64 -or $parts[1].Length -ne 64) {
        throw ".contest-key must be '<64-hex AES-256>:<64-hex Ed25519 public key>'."
    }
    $aesHex = $parts[0]
    $signPrivHex = (Get-Content -Path $signKeyFile -Raw).Trim()
    if ($signPrivHex.Length -ne 128) {
        throw ".contest-sign.key must contain exactly 128 hex characters (64-byte Ed25519 private key)."
    }

    Write-Host "Using paired AES-256 + Ed25519 contest keys (.contest-key for read-only admins, .contest-sign.key ONLY in participant binaries)." -ForegroundColor Yellow

    $dist = Join-Path $root "dist"
    New-Item -ItemType Directory -Force -Path $dist | Out-Null

    # Clean up legacy organizer binary names if present.
    Remove-Item -Path (Join-Path $dist "codemon-review.exe") -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $dist "codemon-review.exe~") -Force -ErrorAction SilentlyContinue

    $ldflags = "-s -w -X github.com/vvadithya/codemon-monitor/internal/format.secretKeyHex=$aesHex -X github.com/vvadithya/codemon-monitor/internal/format.signPrivKeyHex=$signPrivHex"

    # Embed Windows PE metadata (reduces Microsoft Defender heuristics).
    if (Get-Command go-winres -ErrorAction SilentlyContinue) {
        Write-Host "Generating Windows PE metadata (.syso)..." -ForegroundColor Cyan
        & go-winres make --in cmd/codemon/winres/winres.json --out cmd/codemon/rsrc --arch amd64
        if ($LASTEXITCODE -ne 0) {
            throw "go-winres failed"
        }
    } else {
        Write-Warning "go-winres not found; building Windows binary without embedded PE metadata."
    }

    $env:CGO_ENABLED = "0"

    Write-Host "Building dist/codemon-windows-amd64.exe ..." -ForegroundColor Cyan
    $env:GOOS = "windows"; $env:GOARCH = "amd64"
    & go build -trimpath -ldflags $ldflags -o dist/codemon-windows-amd64.exe ./cmd/codemon
    if ($LASTEXITCODE -ne 0) { throw "windows/amd64 build failed" }

    Write-Host "Building dist/codemon-admin.exe (no key baked in)..." -ForegroundColor Cyan
    $env:GOOS = "windows"; $env:GOARCH = "amd64"
    & go build -trimpath -ldflags "-s -w" -o dist/codemon-admin.exe ./cmd/codemon-review
    if ($LASTEXITCODE -ne 0) { throw "codemon-admin build failed" }

    # Remove .syso after Windows builds (optional cleanup).
    Remove-Item -Path cmd/codemon/rsrc_windows_amd64.syso -ErrorAction SilentlyContinue

    Write-Host "Building dist/codemon-darwin-arm64.zip ..." -ForegroundColor Cyan
    $env:GOOS = "darwin"; $env:GOARCH = "arm64"
    & go build -trimpath -ldflags $ldflags -o dist/codemon-darwin-arm64 ./cmd/codemon
    if ($LASTEXITCODE -ne 0) { throw "darwin/arm64 build failed" }
    $env:GOOS = "windows"; $env:GOARCH = "amd64"
    & go run ./scripts/pack.go zip dist/codemon-darwin-arm64 dist/codemon-darwin-arm64.zip
    if ($LASTEXITCODE -ne 0) { throw "darwin/arm64 pack failed" }
    Remove-Item -Path dist/codemon-darwin-arm64 -Force

    Write-Host "Building dist/codemon-darwin-amd64.zip ..." -ForegroundColor Cyan
    $env:GOOS = "darwin"; $env:GOARCH = "amd64"
    & go build -trimpath -ldflags $ldflags -o dist/codemon-darwin-amd64 ./cmd/codemon
    if ($LASTEXITCODE -ne 0) { throw "darwin/amd64 build failed" }
    $env:GOOS = "windows"; $env:GOARCH = "amd64"
    & go run ./scripts/pack.go zip dist/codemon-darwin-amd64 dist/codemon-darwin-amd64.zip
    if ($LASTEXITCODE -ne 0) { throw "darwin/amd64 pack failed" }
    Remove-Item -Path dist/codemon-darwin-amd64 -Force

    Write-Host "Building dist/codemon-linux-amd64.tar.gz ..." -ForegroundColor Cyan
    $env:GOOS = "linux"; $env:GOARCH = "amd64"
    & go build -trimpath -ldflags $ldflags -o dist/codemon-linux-amd64 ./cmd/codemon
    if ($LASTEXITCODE -ne 0) { throw "linux/amd64 build failed" }
    $env:GOOS = "windows"; $env:GOARCH = "amd64"
    & go run ./scripts/pack.go targz dist/codemon-linux-amd64 dist/codemon-linux-amd64.tar.gz
    if ($LASTEXITCODE -ne 0) { throw "linux/amd64 pack failed" }
    Remove-Item -Path dist/codemon-linux-amd64 -Force

    Write-Host "`nBuild complete! Artifacts in dist/:" -ForegroundColor Green
    Get-ChildItem dist | Select-Object Name, @{Name="SizeMB";Expression={[math]::Round($_.Length/1MB,2)}} | Format-Table -AutoSize
}
finally {
    Pop-Location
}
