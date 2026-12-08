@echo off
setlocal
set "ROXY_DATA_DIR=%~dp0data"
set "ROXY_BRIDGE_DIR=%~dp0data\bridge"
start "" "%~dp0RoxyAutomation.exe"
