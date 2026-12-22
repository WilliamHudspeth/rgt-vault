@echo off
rem Double-click to start the RGT Vault demo (runs in WSL). Close this window to stop it.
title RGT Vault demo
wsl.exe --cd "%~dp0." -- bash ./run.sh %*
if errorlevel 1 pause
