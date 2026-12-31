@echo off
REM Starts the recovery helper. Finds Python 3 for you; if it isn't installed,
REM it tells you where to get it. Double-click this file, or run it from a
REM command prompt in this folder.

cd /d "%~dp0"

REM Windows looks for a program in the current folder before anywhere else,
REM and this folder may have come from a download or a USB stick. With this
REM set it does not, so a py or python dropped in here is never what runs.
set "NoDefaultCurrentDirectoryInExePath=1"

REM -E -s -S: no PYTHON* variables and no installed package gets loaded
REM alongside the helper (a bad package's startup code would otherwise run).
set "PY="
py -3 -E -s -S -c "import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)" >nul 2>nul
if not errorlevel 1 set "PY=py -3"
if not defined PY python -E -s -S -c "import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)" >nul 2>nul
if not defined PY if not errorlevel 1 set "PY=python"

if defined PY %PY% -E -s -S recover.py %*

if not defined PY (
    echo.
    echo This helper needs Python 3, which isn't installed on this computer yet.
    echo.
    echo Install it from   https://www.python.org/downloads/
    echo IMPORTANT: on the first screen of the installer, tick the box
    echo            "Add python.exe to PATH" before clicking Install.
    echo.
    echo Then double-click run.bat again.
    echo.
)

pause
