Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$port = 3080
$url = "http://127.0.0.1:$port"

# 중복 실행 방지
$created = $false
$mutex = New-Object System.Threading.Mutex($true, "Global\SecurityWatchTray", [ref]$created)
if (-not $created) { exit }

New-Item -ItemType Directory -Force -Path "$root\logs" | Out-Null

function Test-Server {
  try { (Invoke-RestMethod "$url/api/health" -TimeoutSec 2).ok -eq $true } catch { $false }
}
function Start-Server {
  if (Test-Server) { return }
  # 의존성이 없으면 먼저 설치 (start.bat과 동일하게 동작)
  if (-not (Test-Path (Join-Path $root "node_modules"))) {
    $notify.Text = "Security Watch: 최초 설치 중"
    Start-Process -FilePath "cmd.exe" -ArgumentList "/c npm install >> logs\server.log 2>&1" -WindowStyle Hidden -WorkingDirectory $root -Wait
  }
  Start-Process -FilePath "cmd.exe" -ArgumentList "/c node src\server.js >> logs\server.log 2>&1" -WindowStyle Hidden -WorkingDirectory $root
}
function Stop-Server {
  # 3080 포트를 쓰는 프로세스 중 Security Watch 서버(node ... src\server.js)만 종료
  Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty OwningProcess -Unique |
    ForEach-Object {
      $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $_" -ErrorAction SilentlyContinue
      if ($proc -and $proc.Name -eq "node.exe" -and $proc.CommandLine -match 'src[\\/]server\.js') {
        Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue
      }
    }
}
function Open-Dashboard {
  try { Start-Process "msedge" -ArgumentList "--app=$url" } catch { Start-Process $url }
}
function New-StatusIcon($color) {
  $bmp = New-Object System.Drawing.Bitmap 32, 32
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = "AntiAlias"
  $g.FillEllipse((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(16, 27, 50))), 1, 1, 30, 30)
  $g.FillEllipse((New-Object System.Drawing.SolidBrush $color), 7, 7, 18, 18)
  $g.Dispose()
  [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}
$iconOn = New-StatusIcon ([System.Drawing.Color]::FromArgb(46, 204, 113))
$iconOff = New-StatusIcon ([System.Drawing.Color]::FromArgb(231, 76, 60))

$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = $iconOff
$notify.Text = "Security Watch: 시작 중"
$notify.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$statusItem = $menu.Items.Add("상태: 확인 중")
$statusItem.Enabled = $false
[void]$menu.Items.Add("-")
$openItem = $menu.Items.Add("대시보드 열기")
$openItem.add_Click({ Open-Dashboard })
$restartItem = $menu.Items.Add("서버 재시작")
$restartItem.add_Click({ Stop-Server; Start-Sleep 1; Start-Server })
$exitItem = $menu.Items.Add("종료 (서버 중지)")
$exitItem.add_Click({
  $timer.Stop(); Stop-Server
  $notify.Visible = $false; $notify.Dispose()
  [System.Windows.Forms.Application]::Exit()
})
$notify.ContextMenuStrip = $menu
$notify.add_DoubleClick({ Open-Dashboard })

$script:lastState = $null
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 5000
$timer.add_Tick({
  $ok = Test-Server
  if ($ok) {
    $notify.Icon = $iconOn; $notify.Text = "Security Watch: 구동 중"; $statusItem.Text = "상태: 구동 중 ($url)"
  } else {
    $notify.Icon = $iconOff; $notify.Text = "Security Watch: 중지됨"; $statusItem.Text = "상태: 중지됨"
  }
  if ($script:lastState -ne $ok -and $script:lastState -ne $null) {
    $notify.ShowBalloonTip(3000, "Security Watch", $(if ($ok) { "서버가 구동 중입니다." } else { "서버가 중지되었습니다." }), "Info")
  }
  $script:lastState = $ok
})

Start-Server
$timer.Start()
Start-Sleep 3
Open-Dashboard
$notify.ShowBalloonTip(3000, "Security Watch", "백그라운드에서 구동 중입니다. 트레이 아이콘을 우클릭하세요.", "Info")
[System.Windows.Forms.Application]::Run()
$mutex.ReleaseMutex()
