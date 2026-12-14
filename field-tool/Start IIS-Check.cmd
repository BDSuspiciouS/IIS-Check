@echo off
rem IIS check December 2026 - Batikan Dulger - version 1.4
rem Double-click this file to start the menu.
title IIS check December 2026
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\IIS-Check-Menu.ps1"
if errorlevel 1 (
  echo.
  echo The menu stopped with an error. See the message above.
  pause
)
