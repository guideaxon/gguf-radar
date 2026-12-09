# Scans every .gguf under a folder and writes a timestamped report to ./reports.
# Usage:  .\scripts\scan_models.ps1 [-Folder "D:\Users\rahul\.lmstudio\models"]
param([string]$Folder = "D:\Users\rahul\.lmstudio\models")
$repo = Split-Path -Parent $PSScriptRoot
$py = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { Write-Error "No .venv found. Run: python -m venv .venv; .\.venv\Scripts\python -m pip install -e ."; exit 1 }
$out = Join-Path $repo "reports"
New-Item -ItemType Directory -Force $out | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
& $py -I (Join-Path $repo "scripts\scan_folder_report.py") $Folder --out "$out\gguf-report-$stamp.txt" --json "$out\gguf-report-$stamp.json"
exit $LASTEXITCODE
