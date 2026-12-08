@echo off
chcp 65001 >nul
cd /d "%~dp0"
if "%~1"=="" (
    python app.py
) else (
    python app.py --log "%~1"
)
pause
