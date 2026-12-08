@echo off
chcp 65001 >nul
echo === Удаление задачи фоновой синхронизации GlobalProtect ===
powershell -NoProfile -ExecutionPolicy Bypass -Command "if (Get-ScheduledTask -TaskName 'GlobalProtect_Archive_Sync' -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName 'GlobalProtect_Archive_Sync' -Confirm:$false; Write-Host '[+] Задача GlobalProtect_Archive_Sync удалена.' -ForegroundColor Green } else { Write-Host '[-] Задача GlobalProtect_Archive_Sync не найдена.' }"
echo.
pause
