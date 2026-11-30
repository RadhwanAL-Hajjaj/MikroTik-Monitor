@echo off
rem Rebuilds MikroTik Monitor: dist\MikroTikMonitor.exe and dist\MikroTikMonitor.apk
rem Output is also saved to build-log-windows.txt and build-log-android.txt
cd /d "%~dp0"
echo ==== Building the Windows app (PyInstaller) ====
powershell -NoProfile -ExecutionPolicy Bypass -Command "& %~dp0build.ps1 2>&1 | Tee-Object -FilePath %~dp0build-log-windows.txt; exit $LASTEXITCODE"
echo.
echo ==== Building the Android app (Gradle) ====
powershell -NoProfile -ExecutionPolicy Bypass -Command "& %~dp0android\build.ps1 2>&1 | Tee-Object -FilePath %~dp0build-log-android.txt; exit $LASTEXITCODE"
echo.
echo ==== Done. Results are in the dist folder. ====
dir /b dist
pause
