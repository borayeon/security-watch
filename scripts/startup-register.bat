@echo off
chcp 65001 > nul
set "ROOT=%~dp0.."
for %%I in ("%ROOT%") do set "ROOT=%%~fI"
set "TARGET=%ROOT%\Security-Watch.vbs"
set "LINK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Security Watch.lnk"

powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%LINK%'); $s.TargetPath='wscript.exe'; $s.Arguments='\"%TARGET%\"'; $s.WorkingDirectory='%ROOT%'; $s.Description='Security Watch'; $s.IconLocation='%ROOT%\assets\icon.ico'; $s.Save()"
if errorlevel 1 (
  echo [오류] 시작프로그램 등록에 실패했습니다.
  pause
  exit /b 1
)
echo [완료] Windows 시작프로그램에 등록했습니다.
echo 경로: %LINK%
pause
