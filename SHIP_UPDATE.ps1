param(
    [string]$Version = $(Read-Host "Enter new version number (e.g., 12.1 or 13.0)")
)
Set-Location "C:\Users\amir7\Documents\AI_Projects\topic-scout"
$PY = "C:\Users\amir7\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
if (-not (Test-Path $PY)) { $PY = "py" }

Write-Host "[1/4] Updating version to v$Version in installer.iss & CHECKPOINT.txt..." -ForegroundColor Cyan
(Get-Content "installer.iss") -replace 'AppVersion=.*', "AppVersion=$Version" -replace 'OutputBaseFilename=Topic-Scout-Setup-v.*', "OutputBaseFilename=Topic-Scout-Setup-v$Version" | Set-Content -Encoding UTF8 "installer.iss"
(Get-Content "CHECKPOINT.txt") -replace 'LAST UPDATED:.*', "LAST UPDATED: $(Get-Date -Format 'yyyy-MM-dd HH:mm') PKT" -replace 'PROGRESS:.*', "PROGRESS: 100% COMPLETED (V$Version RELEASE BUILT & SYNCED)" | Set-Content -Encoding UTF8 "CHECKPOINT.txt"

Write-Host "[2/4] Pushing updated source files to GitHub..." -ForegroundColor Cyan
git add .gitignore CHECKPOINT.txt MASTER_PLAN.txt dashboard.html app_launcher.py topic_scout.ico installer.iss NEW_SESSION_PROMPT.txt START_UPDATE.ps1 SHIP_UPDATE.ps1
git commit -m "Release Topic-Scout v$Version"
git push

Write-Host "[3/4] Rebuilding Topic-Scout.exe with PyInstaller..." -ForegroundColor Cyan
& $PY -m PyInstaller --noconfirm --onedir --windowed `
  --name "Topic-Scout" --icon "topic_scout.ico" `
  --add-data "dashboard.html;." --add-data "keywords.json;." --add-data "topic_scout.ico;." `
  --hidden-import "dashboard_server" --hidden-import "storage_db" `
  --hidden-import "universal_converter" --hidden-import "pro_formats" `
  --hidden-import "pro_tools" --hidden-import "doc_converter" `
  --hidden-import "forensic_engine" --hidden-import "scout_engine" `
  app_launcher.py
Copy-Item -Force dashboard.html, keywords.json, alerts.json, seen_urls.json, topic_scout.ico -Destination dist\Topic-Scout\ -ErrorAction SilentlyContinue

Write-Host "[4/4] Building VLC-style Setup Installer..." -ForegroundColor Cyan
$iscc = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($iscc) {
    & $iscc "installer.iss"
    Write-Host "DONE! New installer ready at: installer_output\Topic-Scout-Setup-v$Version.exe" -ForegroundColor Green
} else {
    Write-Host "Inno Setup (ISCC.exe) not found. Install Inno Setup 6 first." -ForegroundColor Yellow
}
