@echo off
rem Start Shadowfax on this computer (v0.49). Double-click this file, or run it
rem from a terminal: start-shadowfax.bat [-Port 8080] [-NoBrowser]
rem It runs start-shadowfax.ps1, which does the work. Execution policy is
rem bypassed for that one script only, so nothing on the PC is changed.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-shadowfax.ps1" %*
if errorlevel 1 pause
