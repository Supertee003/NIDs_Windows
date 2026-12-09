@echo off
rem Wrapper for the whole-system census, so it runs from any directory without
rem depending on the caller's PATH for a specific Python launcher.
rem
rem   scripts\census.cmd
rem   scripts\census.cmd --since 2026-12-03T20:17:17 --horizon-hours 24
rem
rem Exit codes: 0 OK, 1 WARN, 3 CRITICAL.
setlocal
set "PY=python"
where py >nul 2>nul && set "PY=py -3"
%PY% "%~dp0..\tools\system_census.py" %*
exit /b %ERRORLEVEL%
