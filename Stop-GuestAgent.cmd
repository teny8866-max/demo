@echo off
setlocal
set "ROXY_DATA_DIR=%~dp0data"
set "ROXY_BRIDGE_DIR=%~dp0data\bridge"
start "" /b "%~dp0RoxyAutomation.exe" --stop-guest-agent
