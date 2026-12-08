$ErrorActionPreference = "Stop"

$TaskName = "GlobalProtect_Archive_Sync"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VbsPath = Join-Path $ScriptDir "sync_silent.vbs"
$ArchiveDir = Join-Path $ScriptDir "archive"
$ConfigPath = Join-Path $ArchiveDir "pa_config.json"
$PyHintPath = Join-Path $ArchiveDir "python_path.txt"

if (-not (Test-Path $VbsPath)) {
    throw "Не найден файл: $VbsPath"
}

if (-not (Test-Path $ArchiveDir)) {
    New-Item -ItemType Directory -Path $ArchiveDir -Force | Out-Null
}

# Определяем точный путь к pythonw.exe (или python.exe), чтобы фоновая задача не зависела от PATH
$pyExe = $null
try {
    $detected = (& python -c "import sys, pathlib; p = pathlib.Path(sys.executable); pw = p.with_name('pythonw.exe'); print(pw if pw.exists() else p)" 2>$null)
    if ($detected -and (Test-Path $detected.Trim())) {
        $pyExe = $detected.Trim()
    }
} catch {}

if (-not $pyExe) {
    $cmdPw = Get-Command pythonw.exe -ErrorAction SilentlyContinue
    if ($cmdPw) { $pyExe = $cmdPw.Source }
}
if (-not $pyExe) {
    $cmdPy = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmdPy) { $pyExe = $cmdPy.Source }
}
if ($pyExe) {
    # Сохраняем в UTF-16LE (Unicode), который VBScript OpenTextFile(..., -1) читает точно при любых кириллических путях
    [System.IO.File]::WriteAllText($PyHintPath, $pyExe, [System.Text.Encoding]::Unicode)
    Write-Host "[+] Интерпретатор Python: $pyExe"
} else {
    Write-Host "[!] Предупреждение: не удалось заранее определить путь к pythonw.exe, будет использован PATH." -ForegroundColor Yellow
}

$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

# Запуск через wscript.exe //B //Nologo + sync_silent.vbs полностью скрывает окно (0 миганий)
$Action = New-ScheduledTaskAction `
    -Execute "wscript.exe" `
    -Argument "//B //Nologo `"$VbsPath`" --min-interval-hours 18" `
    -WorkingDirectory $ScriptDir

$TriggerDaily = New-ScheduledTaskTrigger -Daily -At "11:00"
$TriggerLogon = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUser
$TriggerLogon.Delay = "PT2M"

$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 5) `
    -MultipleInstances IgnoreNew

$Principal = New-ScheduledTaskPrincipal `
    -UserId $CurrentUser `
    -LogonType Interactive `
    -RunLevel Limited

$ScheduleNote = "ежедневно в 11:00 + при входе в систему (если прошло >= 18ч)"
try {
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $Action `
        -Trigger @($TriggerDaily, $TriggerLogon) `
        -Settings $Settings `
        -Principal $Principal `
        -Description "Тихая фоновая синхронизация GlobalProtect (Panorama -> archive\gp_archive.csv) без всплывающих окон." `
        -Force | Out-Null
} catch {
    # На части доменных ПК без прав локального администратора триггер AtLogOn запрещён политикой —
    # ставим ежедневный триггер + StartWhenAvailable (Windows сама догонит пропущенный запуск после включения ПК).
    Write-Host "[!] Триггер AtLogOn отклонён политикой Windows — ставлю ежедневный запуск с автодогоном (StartWhenAvailable)." -ForegroundColor Yellow
    $ScheduleNote = "ежедневно в 11:00 + автодогон после включения ПК (если прошло >= 18ч)"
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $Action `
        -Trigger $TriggerDaily `
        -Settings $Settings `
        -Principal $Principal `
        -Description "Тихая фоновая синхронизация GlobalProtect (Panorama -> archive\gp_archive.csv) без всплывающих окон." `
        -Force | Out-Null
}

Write-Host ""
Write-Host "[+] Задача '$TaskName' успешно установлена в Планировщик задач Windows!" -ForegroundColor Green
Write-Host "    Пользователь : $CurrentUser (права администратора не требуются)"
Write-Host "    Расписание   : $ScheduleNote"
Write-Host "    Режим        : полностью скрытый (без всплывающих окон)"
Write-Host "    Журнал       : $ArchiveDir\sync.log"
Write-Host ""

if (-not (Test-Path $ConfigPath)) {
    Write-Host "[!] ВАЖНО: API-ключ ещё не сохранён!" -ForegroundColor Yellow
    Write-Host "    1. Запустите run.bat -> нажмите 'Синхр. с PA' -> подключитесь к Panorama."
    Write-Host "    2. Нажмите 'Сохранить ключ для фонового автосбора' (шифруется через Windows DPAPI)."
    Write-Host "    3. После этого фоновая задача начнёт обновлять архив автоматически."
} else {
    Write-Host "[+] Сохранённый API-ключ найден ($ConfigPath) — автосинхронизация готова к работе." -ForegroundColor Green
    Write-Host "    Для мгновенной проверки можно запустить sync_now.bat."
}
