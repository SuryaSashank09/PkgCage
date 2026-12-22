# Launch separated PkgCage backend (127.0.0.1:8000) and frontend (127.0.0.1:5173)
$ErrorActionPreference = "Stop"

$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py -or $py -like "*WindowsApps*") {
  $candidate = Join-Path $env:LOCALAPPDATA "Python\bin\python.exe"
  if (Test-Path $candidate) { $py = $candidate } else { throw "Python 3 not found. Install Python 3.12+." }
}

Write-Host "Starting PkgCage Backend API on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
$backend = Start-Process -FilePath $py -ArgumentList "backend/server.py" -PassThru

Write-Host "Starting PkgCage Frontend UI on http://127.0.0.1:5173 ..." -ForegroundColor Green
$frontend = Start-Process -FilePath "node" -ArgumentList "frontend/server.js" -PassThru

Write-Host ""
Write-Host "PkgCage Platform is running:" -ForegroundColor White
Write-Host "  Frontend : http://127.0.0.1:5173"
Write-Host "  Backend  : http://127.0.0.1:8000/api/v1/health"
Write-Host "Press Ctrl+C or close this window to stop both servers."

try {
  while (-not $backend.HasExited -and -not $frontend.HasExited) {
    Start-Sleep -Seconds 1
  }
} finally {
  if ($backend -and -not $backend.HasExited) { Stop-Process -Id $backend.Id -Force }
  if ($frontend -and -not $frontend.HasExited) { Stop-Process -Id $frontend.Id -Force }
  Write-Host "Stopped PkgCage servers." -ForegroundColor Yellow
}
