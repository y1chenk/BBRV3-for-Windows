param(
    [string]$Version = "0.1.1",
    [string]$Target = "x86_64-pc-windows-msvc",
    [string]$OutputRoot = "release-assets",
    [switch]$BundleLocalDriver = $false
)

$ErrorActionPreference = "Stop"

Write-Host "==> Building release workspace ($Target)..."
cargo build --release --target $Target -p bbr3-edge-relay -p bbr3-gui -p bbr3-helper -p bbr3-setup
if ($LASTEXITCODE -ne 0) { throw "Release build failed with exit code $LASTEXITCODE" }

$binDir = Join-Path "target" "$Target\release"
$pkgName = "bbr3-edge-relay-v$Version-windows-x64"
$stageDir = Join-Path $OutputRoot $pkgName
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

$artifacts = @(
    "bbr3-edge-relay.exe",
    "bbr3-gui.exe",
    "bbr3-helper.exe",
    "bbr3-setup.exe"
)
foreach ($exe in $artifacts) {
    $srcPath = Join-Path $binDir $exe
    $destPath = Join-Path $stageDir $exe
    try {
        Copy-Item -Path $srcPath -Destination $destPath -Force -ErrorAction Stop
        if ($exe -eq "bbr3-edge-relay.exe") {
            $stagedNew = "$destPath.new"
            if (Test-Path $stagedNew) { Remove-Item -Force $stagedNew -ErrorAction SilentlyContinue }
        }
    } catch {
        if ($exe -eq "bbr3-edge-relay.exe") {
            $stagedNew = "$destPath.new"
            Copy-Item -Path $srcPath -Destination $stagedNew -Force
            Write-Host "==> Service is running; staged $exe as $stagedNew (bbr3-gui.exe will apply it automatically on next launch)."
        } else {
            $oldPath = "$destPath.old"
            if (Test-Path $oldPath) { Remove-Item -Force $oldPath -ErrorAction SilentlyContinue }
            Move-Item -Path $destPath -Destination $oldPath -Force
            Copy-Item -Path $srcPath -Destination $destPath -Force
            Write-Host "==> Replaced running $exe via rename-aside ($oldPath)."
        }
    }
}

foreach ($doc in @("WinDivert64.sys", "config.example.toml", "LICENSE", "README.md", "README.zh-TW.md")) {
    if (Test-Path $doc) {
        $destDoc = Join-Path $stageDir $doc
        try {
            Copy-Item -Path $doc -Destination $destDoc -Force -ErrorAction Stop
        } catch {
            if ($doc -eq "WinDivert64.sys" -and (Test-Path $destDoc)) {
                Write-Host "==> $doc is currently loaded by the running kernel driver; keeping existing staged driver."
            } else {
                throw
            }
        }
    }
}

$zipStage = Join-Path $OutputRoot ".zip-stage-$Version"
if (Test-Path $zipStage) { Remove-Item -Recurse -Force $zipStage }
New-Item -ItemType Directory -Force -Path $zipStage | Out-Null
foreach ($exe in $artifacts) {
    Copy-Item -Path (Join-Path $binDir $exe) -Destination (Join-Path $zipStage $exe) -Force
}
$zipDocs = @("config.example.toml", "LICENSE", "README.md", "README.zh-TW.md")
if ($BundleLocalDriver) {
    $zipDocs += "WinDivert64.sys"
}
foreach ($doc in $zipDocs) {
    if (Test-Path $doc) {
        Copy-Item -Path $doc -Destination (Join-Path $zipStage $doc) -Force
    }
}

$zipPath = Join-Path $OutputRoot "$pkgName.zip"
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Compress-Archive -Path (Join-Path $zipStage "*") -DestinationPath $zipPath -CompressionLevel Optimal

$hashes = Get-ChildItem -Path $zipStage -File | ForEach-Object {
    $h = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLowerInvariant()
    "$h  $($_.Name)"
}
Remove-Item -Recurse -Force $zipStage
$zipHash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
$hashes += "$zipHash  $pkgName.zip"
Set-Content -Path (Join-Path $OutputRoot "SHA256SUMS.txt") -Value $hashes -Encoding UTF8

Write-Host "==> Package created: $zipPath"
Write-Host "==> SHA256SUMS written to $(Join-Path $OutputRoot 'SHA256SUMS.txt')"
