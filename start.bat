@echo off
chcp 65001 > nul
cd /d "%~dp0"
if not exist node_modules (
  echo [설치] npm install 실행 중...
  call npm install
  if errorlevel 1 (
    echo [오류] npm install 실패. Node.js와 인터넷 연결을 확인하세요.
    pause
    exit /b 1
  )
)
echo [실행] Security Watch 시작
call npm start
pause
