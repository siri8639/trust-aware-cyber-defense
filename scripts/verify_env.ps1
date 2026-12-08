# Phase 2 environment check for Windows PowerShell.
# Run from the project folder:   .\scripts\verify_env.ps1
# If scripts are blocked:        powershell -ExecutionPolicy Bypass -File .\scripts\verify_env.ps1
#
# Step 1 checks the installed tools. Step 2 runs scripts/verify_env.py, which
# checks .env, the containers and the backend health endpoint.

$ErrorActionPreference = "Continue"
$failed = $false

function Show-Tool {
    param([string]$Label, [scriptblock]$Command, [string]$Hint)
    try {
        $output = (& $Command 2>&1 | Select-Object -First 1) -as [string]
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($output)) { throw "no output" }
        Write-Host "[PASS] $Label - $($output.Trim())"
        return $true
    } catch {
        Write-Host "[FAIL] $Label - $Hint" -ForegroundColor Red
        return $false
    }
}

Write-Host "== Step 1: tools =="
$pythonExe = Join-Path $PSScriptRoot "..\backend\.venv\Scripts\python.exe"
if (-not (Test-Path $pythonExe)) { $pythonExe = "python" }

if (-not (Show-Tool "Python (3.11 or 3.12)" { & $pythonExe --version } "install Python 3.12 from python.org")) { $failed = $true }
if (-not (Show-Tool "Node.js (20.19+ or 22.12+)" { node --version } "install Node.js 22 LTS from nodejs.org")) { $failed = $true }
if (-not (Show-Tool "npm" { npm --version } "comes with Node.js")) { $failed = $true }
if (-not (Show-Tool "Docker" { docker --version } "install and start Docker Desktop")) { $failed = $true }
if (-not (Show-Tool "Docker Compose" { docker compose version } "update Docker Desktop")) { $failed = $true }
Show-Tool "Git (optional)" { git --version } "install Git for Windows" | Out-Null

Write-Host ""
Write-Host "== Step 2: configuration, containers and backend =="
$checker = Join-Path $PSScriptRoot "verify_env.py"
& $pythonExe $checker @args
if ($LASTEXITCODE -ne 0) { $failed = $true }

if ($failed) { exit 1 } else { exit 0 }
