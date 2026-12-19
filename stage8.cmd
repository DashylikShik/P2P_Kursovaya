@echo off
setlocal
cd /d "%~dp0" || exit /b 1
py -m checks.stage78 || exit /b 1
py -m checks.verify78 || exit /b 1
py -m checks.stats8 || exit /b 1
start "" "analysis78\statistics.html"
