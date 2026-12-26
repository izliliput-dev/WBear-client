param(
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$AppName = "WBear VPN"
$ExeName = "wbear-vpn-rs.exe"
$DllName = "xray_ffi.dll"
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
$SrcDll = Join-Path $ScriptDir "resources\bin\$DllName"
$SrcPatch = Join-Path $ScriptDir "scripts\patch_xray_rust.py"

if (-not (Test-Path $SrcExe)) {
    throw "Не найден $SrcExe. Распакуйте архив релиза и запустите скрипт из его папки."
}
if (-not (Test-Path $SrcDll)) {
    throw "Не найден $SrcDll."
}

New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "resources\bin") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "scripts") | Out-Null
Copy-Item -Force $SrcExe (Join-Path $InstallDir $ExeName)
Copy-Item -Force $SrcDll (Join-Path $InstallDir $DllName)
Copy-Item -Force $SrcDll (Join-Path $InstallDir "resources\bin\$DllName")
if (Test-Path $SrcPatch) {
    Copy-Item -Force $SrcPatch (Join-Path $InstallDir "scripts\patch_xray_rust.py")
}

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
