# The WRAP icon: a prompt mark on a rounded square, drawn for each size. Dot-sourced by
# Build-Setup.ps1 and host-app\Build-HostApp.ps1.
Add-Type -AssemblyName System.Drawing

function New-WrapMark([int]$Size) {
    $bmp = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.Clear([System.Drawing.Color]::Transparent)
        $s = [single]$Size
        $inset = [single]([Math]::Max(0.5, $s * 0.03))
        $r = [single]($s * 0.22)
        $w = $s - 2 * $inset
        $path = New-Object System.Drawing.Drawing2D.GraphicsPath
        $path.AddArc($inset, $inset, 2 * $r, 2 * $r, 180, 90)
        $path.AddArc($inset + $w - 2 * $r, $inset, 2 * $r, 2 * $r, 270, 90)
        $path.AddArc($inset + $w - 2 * $r, $inset + $w - 2 * $r, 2 * $r, 2 * $r, 0, 90)
        $path.AddArc($inset, $inset + $w - 2 * $r, 2 * $r, 2 * $r, 90, 90)
        $path.CloseFigure()
        $top = [System.Drawing.Color]::FromArgb(255, 0x2F, 0x66, 0xD6)
        $bottom = [System.Drawing.Color]::FromArgb(255, 0x1C, 0x46, 0xA8)
        $rect = New-Object System.Drawing.RectangleF(0, 0, $s, $s)
        $fill = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, $top, $bottom, [System.Drawing.Drawing2D.LinearGradientMode]::Vertical)
        $g.FillPath($fill, $path)
        $fill.Dispose()
        $path.Dispose()

        # The prompt: a chevron and a cursor bar, snapped to whole pixels at small sizes.
        $stroke = [single]([Math]::Max(2.0, [Math]::Round($s * 0.115)))
        $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, $stroke)
        $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
        function Snap([double]$v) { if ($Size -le 32) { [single]([Math]::Round($v) + (($stroke % 2) / 2)) } else { [single]$v } }
        $x0 = Snap ($s * 0.27); $y0 = Snap ($s * 0.29)
        $x1 = Snap ($s * 0.49); $y1 = Snap ($s * 0.50)
        $y2 = Snap ($s * 0.71)
        $g.DrawLines($pen, [System.Drawing.PointF[]]@(
            (New-Object System.Drawing.PointF($x0, $y0)),
            (New-Object System.Drawing.PointF($x1, $y1)),
            (New-Object System.Drawing.PointF($x0, $y2))))
        $g.DrawLine($pen, (Snap ($s * 0.56)), $y2, (Snap ($s * 0.75)), $y2)
        $pen.Dispose()
    } finally {
        $g.Dispose()
    }
    return $bmp
}

function Get-PngBytes($bmp) {
    $ms = New-Object IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    return , $ms.ToArray()
}

# An icon image entry as a 32-bit DIB (BITMAPINFOHEADER, bottom-up BGRA, then the AND mask).
function Get-DibBytes($bmp) {
    $n = $bmp.Width
    $rect = New-Object System.Drawing.Rectangle(0, 0, $n, $n)
    $data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $pixels = New-Object byte[] ($n * $n * 4)
    try {
        for ($y = 0; $y -lt $n; $y++) {
            [Runtime.InteropServices.Marshal]::Copy([IntPtr]($data.Scan0.ToInt64() + $y * $data.Stride), $pixels, $y * $n * 4, $n * 4)
        }
    } finally { $bmp.UnlockBits($data) }
    $maskStride = [int]([Math]::Ceiling($n / 32.0) * 4)
    $ms = New-Object IO.MemoryStream
    $w = New-Object IO.BinaryWriter($ms)
    $w.Write([int]40); $w.Write([int]$n); $w.Write([int]($n * 2)); $w.Write([int16]1); $w.Write([int16]32)
    $w.Write([int]0); $w.Write([int]($n * $n * 4 + $maskStride * $n)); $w.Write([int]0); $w.Write([int]0); $w.Write([int]0); $w.Write([int]0)
    for ($y = $n - 1; $y -ge 0; $y--) { $w.Write($pixels, $y * $n * 4, $n * 4) }
    for ($y = $n - 1; $y -ge 0; $y--) {
        $row = New-Object byte[] $maskStride
        for ($x = 0; $x -lt $n; $x++) {
            if ($pixels[($y * $n + $x) * 4 + 3] -eq 0) { $row[[int][Math]::Floor($x / 8)] = $row[[int][Math]::Floor($x / 8)] -bor (0x80 -shr ($x % 8)) }
        }
        $w.Write($row)
    }
    $w.Flush()
    return , $ms.ToArray()
}

function New-WrapIcon {
    param([Parameter(Mandatory)][string]$Path, [string]$PngPath)
    $sizes = 16, 24, 32, 48, 256
    $images = @()
    foreach ($size in $sizes) {
        $bmp = New-WrapMark $size
        try {
            if ($size -eq 256) {
                $bytes = Get-PngBytes $bmp
                if ($PngPath) { [IO.File]::WriteAllBytes($PngPath, $bytes) }
            } else {
                $bytes = Get-DibBytes $bmp
            }
        } finally { $bmp.Dispose() }
        $images += , @($size, $bytes)
    }
    $ico = New-Object IO.MemoryStream
    $iw = New-Object IO.BinaryWriter($ico)
    $iw.Write([int16]0); $iw.Write([int16]1); $iw.Write([int16]$images.Count)
    $offset = 6 + 16 * $images.Count
    foreach ($img in $images) {
        $size = $img[0]; $bytes = $img[1]
        $dim = if ($size -ge 256) { 0 } else { $size }
        $iw.Write([byte]$dim); $iw.Write([byte]$dim); $iw.Write([byte]0); $iw.Write([byte]0)
        $iw.Write([int16]1); $iw.Write([int16]32); $iw.Write([int]$bytes.Length); $iw.Write([int]$offset)
        $offset += $bytes.Length
    }
    foreach ($img in $images) { $iw.Write([byte[]]$img[1]) }
    $iw.Flush()
    [IO.File]::WriteAllBytes($Path, $ico.ToArray())
}
