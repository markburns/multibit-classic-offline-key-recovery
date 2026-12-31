@echo off
REM Starts the recovery helper. Finds Python 3 for you; if it isn't installed,
REM it tells you where to get it. Double-click this file, or run it from a
REM command prompt in this folder.

cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
    REM -E -s -S: no PYTHON* variables and no installed package gets loaded
    REM alongside the helper (a bad package's startup code would otherwise run).
    py -3 -E -s -S recover.py %*
    goto done
)

where python >nul 2>nul
if %errorlevel%==0 (
    python -E -s -S recover.py %*
    goto done
)

echo.
echo This helper needs Python 3, which isn't installed on this computer yet.
echo.
echo Install it from   https://www.python.org/downloads/
echo IMPORTANT: on the first screen of the installer, tick the box
echo            "Add python.exe to PATH" before clicking Install.
echo.
echo Then double-click run.bat again.
echo.

:done
pause
