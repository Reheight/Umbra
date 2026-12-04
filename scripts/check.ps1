# Runs every check the project has. Use before committing:
#
#   powershell -ExecutionPolicy Bypass -File scripts/check.ps1
#
# -Quick skips the slower end-to-end tests and the dependency audit.
param([switch]$Quick)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$failed = @()

function Step($name, [scriptblock]$run) {
    Write-Host "`n== $name ==" -ForegroundColor Cyan
    & $run
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: $name" -ForegroundColor Red
        $script:failed += $name
    }
}

Step 'Rust lints (clippy, warnings are errors)' { cargo clippy --workspace --all-targets -- -D warnings }
if ($Quick) {
    Step 'Rust unit tests' { cargo test --workspace --lib }
} else {
    Step 'Rust tests (unit, end-to-end, robustness)' { cargo test --workspace }
}
Step 'UI type check' { npm --prefix apps/desktop run check }
Step 'Web edition: every desktop command is covered' { node scripts/check-commands.mjs }
if ((rustup target list --installed) -contains 'wasm32-unknown-unknown') {
    Step 'Web edition: the engine compiles to WebAssembly' { cargo check -p umbra-web --target wasm32-unknown-unknown }
} else {
    Write-Host "`nThe wasm32 target is not installed; skipping the web engine check." -ForegroundColor Yellow
    Write-Host 'Install it with: rustup target add wasm32-unknown-unknown' -ForegroundColor Yellow
}

if (-not $Quick) {
    if (Get-Command cargo-audit -ErrorAction SilentlyContinue) {
        Step 'Dependency advisories (cargo audit)' { cargo audit }
    } else {
        Write-Host "`ncargo-audit is not installed; skipping the advisory check." -ForegroundColor Yellow
        Write-Host 'Install it with: cargo install cargo-audit --locked' -ForegroundColor Yellow
    }
}

Write-Host ''
if ($failed.Count -gt 0) {
    Write-Host ("Failed: " + ($failed -join '; ')) -ForegroundColor Red
    exit 1
}
Write-Host 'All checks passed.' -ForegroundColor Green
