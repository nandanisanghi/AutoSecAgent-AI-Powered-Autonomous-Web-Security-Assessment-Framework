# One-time local setup on Windows (PowerShell). Run from the repository root:
#   powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env"; Write-Host "Created .env from .env.example" }

Write-Host "== Backend: Python virtual environment"
if (Get-Command uv -ErrorAction SilentlyContinue) {
  uv venv --python 3.12 backend\.venv
  uv pip install --python backend\.venv -r backend\requirements-dev.txt
} else {
  py -3.12 -m venv backend\.venv
  backend\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
}
backend\.venv\Scripts\python.exe -m playwright install chromium

Write-Host "== Frontend: npm dependencies"
Push-Location frontend
npm install --no-audit --no-fund
Pop-Location

Write-Host "Setup complete. Start everything with: powershell -File scripts\run-dev.ps1"
