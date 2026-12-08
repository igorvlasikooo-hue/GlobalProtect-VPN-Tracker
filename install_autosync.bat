@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === Установка тихой фоновой синхронизации GlobalProtect ===
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup_autosync.ps1"
echo.
pause
