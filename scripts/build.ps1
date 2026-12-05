# Build both editions of Umbra, as every build should:
#
#   1. the web edition: the engine compiled to WebAssembly, then the Svelte
#      app for the browser, zipped to dist/umbra-web-<version>.zip (the same
#      files the Docker image serves);
#   2. the Windows app: the Tauri MSI and NSIS installers.
#
#   powershell -ExecutionPolicy Bypass -File scripts/build.ps1
#
# -WebOnly / -DesktopOnly build one of them. Stops at the first failure.
param([switch]$WebOnly, [switch]$DesktopOnly)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$app = 'apps/desktop'
$version = (Get-Content "$app/package.json" -Raw | ConvertFrom-Json).version

function Run($name, [scriptblock]$cmd) {
    Write-Host "`n== $name ==" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: $name" -ForegroundColor Red
        exit 1
    }
}

if (-not $DesktopOnly) {
    Run 'Web edition: engine (WebAssembly) and app' { npm --prefix $app run build:web }
    New-Item -ItemType Directory -Force dist | Out-Null
    $zip = "dist/umbra-web-$version.zip"
    if (Test-Path $zip) { Remove-Item $zip }
    Copy-Item LICENSE.md, THIRD_PARTY_NOTICES.md -Destination "$app/build-web/"
    Compress-Archive -Path "$app/build-web/*" -DestinationPath $zip
    Write-Host "web edition: $zip" -ForegroundColor Green
}

if (-not $WebOnly) {
    Run 'Windows app: MSI and NSIS installers' { npm --prefix $app run release }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    Get-ChildItem "$target/release/bundle" -Recurse -Include *.msi, *-setup.exe -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Host "windows app: $($_.FullName)" -ForegroundColor Green }
}
