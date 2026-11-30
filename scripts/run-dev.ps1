# Starts the training lab (8090), the API (8700) and the Vite dev server (5173) in separate windows.
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root "backend\.venv\Scripts\python.exe"

Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$root'; & '$py' lab\vulnerable_demo_app\app.py" -WindowStyle Normal
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$root'; & '$py' -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8700" -WindowStyle Normal
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$root\frontend'; npm run dev" -WindowStyle Normal

Write-Host "Lab:      http://127.0.0.1:8090/"
Write-Host "API docs: http://127.0.0.1:8700/docs"
Write-Host "Web UI:   http://localhost:5173/"
