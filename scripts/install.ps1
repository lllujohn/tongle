# 通了（tongle）Windows 一键安装脚本（无需管理员权限）
# 用法：irm https://raw.githubusercontent.com/lllujohn/tongle/main/scripts/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = "lllujohn/tongle"
$ArchRaw = if ($env:PROCESSOR_ARCHITECTURE) { $env:PROCESSOR_ARCHITECTURE.ToUpperInvariant() } else { "AMD64" }
$Arch = switch ($ArchRaw) {
    "ARM64" { "arm64" }
    default { "amd64" }
}

$Version = $env:TONGLE_VERSION
if ([string]::IsNullOrWhiteSpace($Version)) {
    Write-Host "正在获取 tongle 最新版本..."
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "tongle-installer" }
    $Version = $Release.tag_name
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    throw "未能获取最新 Release 版本，请手动访问 https://github.com/$Repo/releases 下载。"
}

$Archive = "tongle_${Version}_windows_${Arch}.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tongle-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    $SumPath = Join-Path $TmpDir "checksums.txt"

    Write-Host "正在下载 $Archive（Windows $Arch）..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $SumPath -UseBasicParsing

    $ExpectedLine = Get-Content $SumPath | Where-Object { $_ -match ("\s+\*?" + [regex]::Escape($Archive) + "$") } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "checksums.txt 中未找到 $Archive 的校验记录，已中止安装。"
    }
    $ExpectedSha = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
    $ActualSha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ExpectedSha -ne $ActualSha) {
        throw "SHA256 校验失败（期望 $ExpectedSha，实际 $ActualSha），已中止安装。"
    }
    Write-Host "SHA256 校验通过。"

    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\tongle"
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path (Join-Path $ExtractDir "tongle.exe") -Destination (Join-Path $InstallDir "tongle.exe") -Force

    # 将安装目录加入当前用户 PATH（不重复写入，无需管理员权限）
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Entries = if ($UserPath) { $UserPath -split ";" | Where-Object { $_ -ne "" } } else { @() }
    if ($Entries -notcontains $InstallDir) {
        $NewPath = (($Entries + $InstallDir) -join ";")
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
    }

    Write-Host ""
    Write-Host "✅ 通了（tongle $Version）已安装到：$InstallDir\tongle.exe" -ForegroundColor Green
    Write-Host "现在可直接运行：tongle ui（打开一体化可视化诊断台）或 tongle（终端快检）"
    Write-Host "提示：如果当前窗口尚未识别 tongle 命令，重开终端或直接运行 & `"$InstallDir\tongle.exe`" ui 即可。"
}
finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
