@echo off
REM Self-elevating launcher for box2-usb-isolate.ps1 (-Install).
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -ExecutionPolicy Bypass -File "%~dp0box2-usb-isolate.ps1" -Install
echo.
echo ==================================================================
echo  Done. Review the lines above (internet default route = Wi-Fi?).
echo  This window stays open so you can read it. Press any key to close.
echo ==================================================================
pause >nul
