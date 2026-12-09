@echo off
rem Wrapper so the soak closure runs without changing the machine's execution
rem policy, and without depending on the caller's current directory.
rem
rem   scripts\close_soak_gate.cmd
rem   scripts\close_soak_gate.cmd -Push
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0close_soak_gate.ps1" %*
exit /b %ERRORLEVEL%
