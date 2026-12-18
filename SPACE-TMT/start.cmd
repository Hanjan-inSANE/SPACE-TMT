@echo off
setlocal
cd /d "%~dp0"
rem A registered launcher can point to an installation that has been removed.
py -3 -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if not errorlevel 1 (
    py -3 -B server.py %*
    goto done
)
for /d %%D in ("%LOCALAPPDATA%\Python\pythoncore-3.*" "%LOCALAPPDATA%\Programs\Python\Python3*") do (
    if exist "%%~fD\python.exe" (
        "%%~fD\python.exe" -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
        if not errorlevel 1 (
            set "runtime=%%~fD\python.exe"
            goto direct
        )
    )
)
python -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if not errorlevel 1 goto python
echo Python 3.10 or newer is required. Install Python and restart this launcher.
pause
exit /b 1
:direct
"%runtime%" -B server.py %*
goto done
:python
python -B server.py %*
:done
if not errorlevel 1 exit /b 0
pause
exit /b 1
