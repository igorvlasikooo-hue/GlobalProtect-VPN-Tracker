@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo [*] Запуск синхронизации с Panorama (окно хранения: 365 дней)...
python app.py --sync --verbose
if errorlevel 1 (
    echo [!] Синхронизация завершилась с ошибкой. Подробности в archive\sync.log
)
echo.
pause
