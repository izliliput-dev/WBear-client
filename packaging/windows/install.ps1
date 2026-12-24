param(
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$AppName = "WBear VPN"
$ExeName = "wbear-vpn-rs.exe"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\WBear VPN"
$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$AppName"
$DesktopLink = Join-Path ([Environment]::GetFolderPath("Desktop")) "$AppName.lnk"

if ($Uninstall) {
    Write-Host "Удаление $AppName..."
    Remove-Item -Force -ErrorAction SilentlyContinue $DesktopLink
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StartMenuDir
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $InstallDir
    Write-Host "Готово."
    exit 0
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcExe = Join-Path $ScriptDir $ExeName
$SrcSingbox = Join-Path $ScriptDir "resources\bin\sing-box.exe"

if (-not (Test-Path $SrcExe)) {
    throw "Не найден $SrcExe. Распакуйте архив релиза и запустите скрипт из его папки."
}
if (-not (Test-Path $SrcSingbox)) {
    throw "Не найден $SrcSingbox."
}

New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "resources\bin") | Out-Null
Copy-Item -Force $SrcExe (Join-Path $InstallDir $ExeName)
Copy-Item -Force $SrcSingbox (Join-Path $InstallDir "resources\bin\sing-box.exe")

New-Item -ItemType Directory -Force -Path $StartMenuDir | Out-Null
$WshShell = New-Object -ComObject WScript.Shell

$StartShortcut = $WshShell.CreateShortcut((Join-Path $StartMenuDir "$AppName.lnk"))
$StartShortcut.TargetPath = Join-Path $InstallDir $ExeName
$StartShortcut.WorkingDirectory = $InstallDir
$StartShortcut.Save()

$DesktopShortcut = $WshShell.CreateShortcut($DesktopLink)
$DesktopShortcut.TargetPath = Join-Path $InstallDir $ExeName
$DesktopShortcut.WorkingDirectory = $InstallDir
$DesktopShortcut.Save()

Write-Host "$AppName установлен в $InstallDir"
