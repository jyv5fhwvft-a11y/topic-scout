Set-Location "C:\Users\amir7\Documents\AI_Projects\topic-scout"
Get-Content -Raw "NEW_SESSION_PROMPT.txt" | Set-Clipboard
Write-Host "COPIED: NEW_SESSION_PROMPT.txt is in your clipboard! Press Ctrl+V in your new chat." -ForegroundColor Green
Start-Process explorer.exe -ArgumentList '/select,"C:\Users\amir7\Documents\AI_Projects\topic-scout\CHECKPOINT.txt"'
