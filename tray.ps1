Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$port = 3080
$url = "http://127.0.0.1:$port"

New-Item -ItemType Directory -Force -Path "$root\logs" | Out-Null
# 공용 폴더 모드(공유 폴더에서 여러 PC가 실행)면 로그를 PC별 파일로 (.env SHARED_MODE=on 이거나 \\서버\공유 경로)
$sharedMode = "auto"
$envFile = Join-Path $root ".env"
if (Test-Path $envFile) {
  foreach ($l in Get-Content $envFile -Encoding UTF8) {
    if ($l -match '^\s*SHARED_MODE\s*=\s*"?([^"#\s]*)') { $sharedMode = $Matches[1].ToLower() }
  }
}
$isShared = @("on", "true", "1", "yes") -contains $sharedMode -or (-not (@("off", "false", "0", "no") -contains $sharedMode) -and $root.StartsWith("\\"))
$logFile = if ($isShared) { "logs\server-$env:COMPUTERNAME.log" } else { "logs\server.log" }

function Test-Server {
  try { (Invoke-RestMethod "$url/api/health" -TimeoutSec 2).ok -eq $true } catch { $false }
}
# 코드 파일(src, public, CHANGELOG.md) 중 가장 최근 수정 시각 (서버의 codeStamp와 같은 기준, 밀리초)
function Get-CodeStamp {
  $files = @(Get-ChildItem -Path (Join-Path $root "src"), (Join-Path $root "public") -File -Recurse -ErrorAction SilentlyContinue)
  $cl = Join-Path $root "CHANGELOG.md"
  if (Test-Path $cl) { $files += Get-Item $cl }
  if (-not $files.Count) { return 0 }
  $t = ($files | Measure-Object -Property LastWriteTimeUtc -Maximum).Maximum
  return [DateTimeOffset]::new([DateTime]::SpecifyKind($t, [DateTimeKind]::Utc)).ToUnixTimeMilliseconds()
}
# 실행 중인 서버가 업데이트 전 코드로 돌고 있는지 (예전 서버는 codeStamp가 없음)
function Test-ServerStale {
  try { $h = Invoke-RestMethod "$url/api/health" -TimeoutSec 2 } catch { return $false }
  if (-not $h.ok) { return $false }
  $stamp = 0; if ($h.codeStamp) { $stamp = [int64]$h.codeStamp }
  return ((Get-CodeStamp) -gt ($stamp + 1000))
}
function Wait-Server {
  for ($i = 0; $i -lt 30; $i++) { if (Test-Server) { return $true }; Start-Sleep -Milliseconds 500 }
  return $false
}
function Start-Server {
  # 업데이트 뒤 예전 코드로 돌고 있으면 새 코드로 다시 시작
  if (Test-ServerStale) { Stop-Server; Start-Sleep 1 }
  if (Test-Server) { return }
  # 의존성이 없으면 먼저 설치 (start.bat과 동일하게 동작)
  if (-not (Test-Path (Join-Path $root "node_modules"))) {
    $notify.Text = "Security Watch: 최초 설치 중"
    Start-Process -FilePath "cmd.exe" -ArgumentList "/c pushd `"$root`" && npm install >> $logFile 2>&1" -WindowStyle Hidden -WorkingDirectory $root -Wait
  }
  Start-Process -FilePath "cmd.exe" -ArgumentList "/c pushd `"$root`" && node src\server.js >> $logFile 2>&1" -WindowStyle Hidden -WorkingDirectory $root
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
# 프로그램 아이콘(assets\icon.ico, 파란 방패) 위에 상태 점: 중지되면 오른쪽 아래 빨간 점
function New-StatusIcon($color) {
  $bmp = New-Object System.Drawing.Bitmap 32, 32
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = "AntiAlias"
  $icoPath = Join-Path $root "assets\icon.ico"
  if (Test-Path $icoPath) {
    $ico = New-Object System.Drawing.Icon($icoPath, 32, 32)
    $g.DrawImage($ico.ToBitmap(), 0, 0, 32, 32); $ico.Dispose()
  } else {
    $g.FillEllipse((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(37, 99, 235))), 1, 1, 30, 30)
  }
  if ($color.R -gt $color.G) {
    $g.FillEllipse((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)), 17, 17, 15, 15)
    $g.FillEllipse((New-Object System.Drawing.SolidBrush $color), 19, 19, 11, 11)
  }
  $g.Dispose()
  [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}
# 이미 트레이가 떠 있으면: 서버가 예전 코드면 새로 시작하고, 대시보드만 열고 끝냄
# (예전에는 아무 반응 없이 종료돼 '실행이 안 되는' 것처럼 보였음)
$created = $false
$mutex = New-Object System.Threading.Mutex($true, "Global\SecurityWatchTray", [ref]$created)
if (-not $created) {
  if (Test-ServerStale) { Stop-Server; Start-Sleep 1 }
  if (-not (Test-Server)) {
    Start-Process -FilePath "cmd.exe" -ArgumentList "/c pushd `"$root`" && node src\server.js >> $logFile 2>&1" -WindowStyle Hidden -WorkingDirectory $root
    [void](Wait-Server)
  }
  Open-Dashboard
  exit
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
$script:failCount = 0
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 5000
$timer.add_Tick({
  # 수집·계산 중 잠깐 응답이 늦은 것을 '중지됨'으로 보지 않음: 5초 기다리고, 3번 연속(약 15초) 실패해야 중지로 표시
  $alive = $false
  try { $alive = (Invoke-RestMethod "$url/api/health" -TimeoutSec 5).ok -eq $true } catch { $alive = $false }
  if ($alive) { $script:failCount = 0 } else { $script:failCount++ }
  $ok = $alive -or ($script:failCount -lt 3 -and $script:lastState -eq $true)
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
