@echo off
rem IIS-Check Scanner - Batikan Dulger - version 1.9.5
rem Double-click this file to start the menu.
title IIS-Check Scanner
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\IIS-Check-Menu.ps1"
if errorlevel 1 (
  echo.
  echo The menu stopped with an error. See the message above.
  pause
)
