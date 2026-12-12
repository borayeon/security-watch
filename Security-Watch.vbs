' Security Watch 실행기: cmd 창 없이 시스템 트레이 앱을 시작합니다.
' (서버 시작, 트레이 아이콘, 대시보드 창 열기는 tray.ps1이 처리)
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = dir
sh.Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & dir & "\tray.ps1""", 0, False
