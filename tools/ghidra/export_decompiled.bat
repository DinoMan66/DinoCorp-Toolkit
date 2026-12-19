@echo off
setlocal
rem ======================================================================
rem  Exports Ghidra's decompiled C for one binary, headless (no Ghidra window).
rem  Usage:  tools\ghidra\export_decompiled.bat Original\game.exe
rem          (or drag the binary onto this file)
rem  Output: decompiled\<file name>.c  (+ .log). tools\next.py, show.py and preread.py read it.
rem  Ghidra's folder is read from tools\ghidra\ghidra_path.txt (one line, e.g. C:\ghidra_11.3_PUBLIC);
rem  that file is personal and is not published (.gitignore).
rem ======================================================================
set HERE=%~dp0
cd /d "%~dp0..\.."
set ROOT=%CD%
if "%~1"=="" (
  echo Usage: export_decompiled.bat ^<binary^>     e.g.  tools\ghidra\export_decompiled.bat Original\game.exe
  pause
  exit /b 1
)
set TARGET=%~f1
set NAME=%~nx1
set PROJ=%ROOT%\ghidra_project
set OUT=%ROOT%\decompiled
if not exist "%HERE%ghidra_path.txt" (
  echo ERROR: create tools\ghidra\ghidra_path.txt with the path of your Ghidra folder in it
  pause
  exit /b 1
)
set /p GHIDRA=<"%HERE%ghidra_path.txt"
if not exist "%GHIDRA%\support\analyzeHeadless.bat" (
  echo ERROR: Ghidra not found at "%GHIDRA%" - fix tools\ghidra\ghidra_path.txt
  pause
  exit /b 1
)
if not exist "%PROJ%" mkdir "%PROJ%"
if not exist "%OUT%"  mkdir "%OUT%"
echo Exporting %TARGET% - this can take a long time for a large binary.
call "%GHIDRA%\support\analyzeHeadless.bat" "%PROJ%" Decomp -import "%TARGET%" -overwrite -scriptPath "%HERE%." -postScript ExportDecompiled.java "%OUT%" > "%OUT%\%NAME%.log" 2>&1
echo.
echo Done: %OUT%\%NAME%.c  (log: %OUT%\%NAME%.log)
pause
