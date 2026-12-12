
@echo off
setlocal

set "VENCORD_USER_DATA_DIR=%APPDATA%\Vencord"
set "VENCORD_DEV_INSTALL=1"

"%VENCORD_USER_DATA_DIR%\dist\Installer\VencordInstallerCli.exe" -install -branch auto

set "RESULT=%ERRORLEVEL%"
exit /b %RESULT%
