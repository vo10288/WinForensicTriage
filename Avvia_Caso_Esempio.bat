@echo off
setlocal
cd /d "%~dp0"
set /p CASEID=Identificativo caso/procedimento: 
set /p OPERATORE=Nome o matricola operatore: 
set /p FULL=Scansione completa di tutti i dischi? [S/N]: 
if /I "%FULL%"=="S" (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0WinForensicTriage.ps1" -CaseId "%CASEID%" -Operator "%OPERATORE%" -FullScan
) else (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0WinForensicTriage.ps1" -CaseId "%CASEID%" -Operator "%OPERATORE%"
)
pause

