# 只读采集脚本（Windows PowerShell）：把中文 Windows 11 下的结构化网络 JSON 保存到临时目录，
# 供制作 internal/platform/testdata/windows/ 的单测样本。
# 用法（普通 PowerShell 即可，不需要管理员权限）：
#   powershell -ExecutionPolicy Bypass -File .\scripts\collect-windows.ps1 [对方局域网IP]

param(
    [string]$PeerIP = ""
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "Continue"

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$outDir = "scratch_fixtures_windows_$stamp"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

Write-Host "==> 正在只读采集 Windows 网络 JSON 样本到 $outDir ..."

Get-NetAdapter -IncludeHidden |
    Select-Object InterfaceIndex, Name, InterfaceDescription,
        @{N='MediaType';E={$_.MediaType.ToString()}},
        @{N='PhysicalMediaType';E={$_.PhysicalMediaType.ToString()}},
        @{N='Status';E={$_.Status.ToString()}} |
    ConvertTo-Json -Compress | Out-File -Encoding utf8 "$outDir\adapters.json"

Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric |
    ConvertTo-Json -Compress | Out-File -Encoding utf8 "$outDir\route_default4.json"

Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric |
    ConvertTo-Json -Compress | Out-File -Encoding utf8 "$outDir\route_table4.json"

Find-NetRoute -RemoteIPAddress '100.100.100.100' -ErrorAction SilentlyContinue |
    Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric |
    ConvertTo-Json -Compress | Out-File -Encoding utf8 "$outDir\find_route_100_100_100_100.json"

if ($PeerIP -ne "") {
    # 发一个空 UDP 包触发 ARP，无需管理员权限
    try {
        $udp = New-Object System.Net.Sockets.UdpClient
        $udp.Send([byte[]]@(0), 1, $PeerIP, 9) | Out-Null
        $udp.Close()
        Start-Sleep -Milliseconds 300
    } catch {}

    Get-NetNeighbor -IPAddress $PeerIP -ErrorAction SilentlyContinue |
        Select-Object IPAddress, LinkLayerAddress, InterfaceIndex, InterfaceAlias, @{N='State';E={$_.State.ToString()}} |
        ConvertTo-Json -Compress | Out-File -Encoding utf8 "$outDir\neighbor_peer.json"

    Find-NetRoute -RemoteIPAddress $PeerIP -ErrorAction SilentlyContinue |
        Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric |
        ConvertTo-Json -Compress | Out-File -Encoding utf8 "$outDir\find_route_peer.json"
}

$tsCandidates = @(
    "tailscale.exe",
    "$env:ProgramFiles\Tailscale\tailscale.exe"
)
foreach ($ts in $tsCandidates) {
    if (Get-Command $ts -ErrorAction SilentlyContinue) {
        & $ts status --json | Out-File -Encoding utf8 "$outDir\tailscale_status.json"
        break
    }
}

Write-Host "采集完成：$outDir"
Write-Host "提示：目录名以 scratch_fixtures_ 开头，已被 .gitignore 忽略；拷入 testdata/ 前请检查脱敏。"
