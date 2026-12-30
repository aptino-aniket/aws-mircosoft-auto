@echo off
title Phishing Simulation Setup Menu
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0menu.ps1"
if errorlevel 1 (
  echo.
  echo Script exited with an error. Press any key to close...
  pause >nul
)
