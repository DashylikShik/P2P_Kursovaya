@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PYTHONUTF8=1"
py -m checks.demo %*
exit /b %errorlevel%
