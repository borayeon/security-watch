@echo off
chcp 65001 > nul
set "LINK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Security Watch.lnk"
if exist "%LINK%" (
  del "%LINK%"
  echo [완료] Windows 시작프로그램에서 제거했습니다.
) else (
  echo [안내] 등록된 시작프로그램 바로가기가 없습니다.
)
pause
