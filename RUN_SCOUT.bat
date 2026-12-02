@echo off
cd /d "C:\Users\amir7\Documents\AI_Projects\topic-scout"
"C:\Users\amir7\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe" scout_engine.py %*
git rev-parse --is-inside-work-tree >nul 2>&1
if %errorlevel%==0 (
    git add LATEST_ALERTS.md seen_urls.json keywords.json MASTER_PLAN.txt CHECKPOINT.txt .gitignore
    git commit -m "Auto-update intelligence feed" >nul 2>&1
    git push >nul 2>&1
    if %errorlevel%==0 echo [GIT PUSHED] Repository updated in real time!
)
if "%~1"=="" pause
