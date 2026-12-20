# Security Watch 아이콘 생성: 파란 방패 + 흰 체크 (assets\icon.ico, public\favicon.svg와 같은 모양)
# 사용: powershell -ExecutionPolicy Bypass -File scripts\make-icon.ps1
Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

function New-ShieldBitmap([int]$size, [System.Drawing.Color]$top, [System.Drawing.Color]$bottom) {
  $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = "AntiAlias"; $g.PixelOffsetMode = "HighQuality"
  $s = [single]$size
  $P = { param($x, $y) New-Object System.Drawing.PointF ([single]($x * $s)), ([single]($y * $s)) }
  $path = New-Object System.Drawing.Drawing2D.GraphicsPath
  $path.AddBezier((& $P .5 .05), (& $P .63 .12), (& $P .77 .16), (& $P .90 .17))
  $path.AddLine((& $P .90 .17), (& $P .90 .46))
  $path.AddBezier((& $P .90 .46), (& $P .90 .71), (& $P .73 .87), (& $P .5 .96))
  $path.AddBezier((& $P .5 .96), (& $P .27 .87), (& $P .10 .71), (& $P .10 .46))
  $path.AddLine((& $P .10 .46), (& $P .10 .17))
  $path.AddBezier((& $P .10 .17), (& $P .23 .16), (& $P .37 .12), (& $P .5 .05))
  $path.CloseFigure()
  $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush((& $P 0 0), (& $P 0 1), $top, $bottom)
  $g.FillPath($brush, $path)
  # 작은 크기에서도 보이도록 체크 굵기를 크기에 맞춰 조정
  $w = [single]([Math]::Max(1.6, $s * $(if ($size -le 24) { .13 } else { .10 })))
  $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), $w
  $pen.StartCap = "Round"; $pen.EndCap = "Round"; $pen.LineJoin = "Round"
  $g.DrawLines($pen, [System.Drawing.PointF[]]@((& $P .32 .50), (& $P .45 .63), (& $P .69 .38)))
  $g.Dispose(); $pen.Dispose(); $brush.Dispose(); $path.Dispose()
  return $bmp
}

$top = [System.Drawing.Color]::FromArgb(59, 130, 246)
$bottom = [System.Drawing.Color]::FromArgb(29, 78, 216)
$sizes = 16, 24, 32, 48, 64, 128, 256
# 256px는 PNG, 그 아래는 32비트 BMP(DIB)로 저장 (.NET Icon 클래스·트레이가 PNG 작은 항목을 못 읽음)
function ConvertTo-IcoEntry([System.Drawing.Bitmap]$bmp) {
  $n = $bmp.Width
  if ($n -ge 256) {
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    return , $ms.ToArray()
  }
  $ms = New-Object System.IO.MemoryStream
  $w = New-Object System.IO.BinaryWriter $ms
  $maskRow = [int]([Math]::Ceiling($n / 32.0) * 4)
  $w.Write([UInt32]40); $w.Write([Int32]$n); $w.Write([Int32]($n * 2)); $w.Write([UInt16]1); $w.Write([UInt16]32)
  $w.Write([UInt32]0); $w.Write([UInt32]($n * $n * 4 + $maskRow * $n)); $w.Write([Int32]0); $w.Write([Int32]0); $w.Write([UInt32]0); $w.Write([UInt32]0)
  for ($y = $n - 1; $y -ge 0; $y--) {
    for ($x = 0; $x -lt $n; $x++) { $c = $bmp.GetPixel($x, $y); $w.Write([byte]$c.B); $w.Write([byte]$c.G); $w.Write([byte]$c.R); $w.Write([byte]$c.A) }
  }
  $w.Write((New-Object byte[] ($maskRow * $n)))
  $w.Flush()
  return , $ms.ToArray()
}
$pngs = foreach ($sz in $sizes) {
  $bmp = New-ShieldBitmap $sz $top $bottom
  $entry = ConvertTo-IcoEntry $bmp
  $bmp.Dispose()
  , $entry
}
$png256 = $pngs[-1]

# ICO 파일 쓰기
$out = Join-Path $root "assets\icon.ico"
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$fs = [System.IO.File]::Create($out)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
  $sz = $sizes[$i]; $dim = $(if ($sz -ge 256) { 0 } else { $sz })
  $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
  $bw.Write([UInt16]1); $bw.Write([UInt16]32)
  $bw.Write([UInt32]$pngs[$i].Length); $bw.Write([UInt32]$offset)
  $offset += $pngs[$i].Length
}
foreach ($p in $pngs) { $bw.Write($p) }
$bw.Close(); $fs.Close()
[System.IO.File]::WriteAllBytes((Join-Path $root "assets\icon-256.png"), $png256)
"생성 완료: $out"
