$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

Get-Process | Where-Object { $_.ProcessName -match 'hyo|upstream|bench' } | Stop-Process -Force
Start-Sleep -Milliseconds 500

$bench = ".\target\release\examples\bench.exe"
$up = ".\target\release\examples\upstream.exe"
$px = ".\target\release\hyo.exe"

function Start-Up($port, $h2) {
    $a = if ($h2) { @("--h2", "127.0.0.1:$port", "up$port") } else { @("127.0.0.1:$port", "up$port") }
    for ($try = 0; $try -lt 3; $try++) {
        $p = Start-Process $up -ArgumentList $a -WindowStyle Hidden -PassThru
        Start-Sleep -Milliseconds 800
        $ok = (Test-NetConnection -ComputerName 127.0.0.1 -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded
        if ($ok) { return $true }
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }
    return $false
}

function Wait-Port($port) {
    for ($i = 0; $i -lt 20; $i++) {
        if ((Test-NetConnection -ComputerName 127.0.0.1 -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded) { return }
        Start-Sleep -Milliseconds 500
    }
}

function Run-Bench($label, $conns, $h2) {
    $h2f = if ($h2) { "--h2" } else { "" }
    $out = & $bench "127.0.0.1:8080" "/bench" $conns 10 28 $h2f
    Write-Output "[$label] $out"
}

# ---- H2 stack ----
Write-Output "=== H2 ==="
$ok1 = Start-Up 9001 $true
$ok2 = Start-Up 9002 $true
Write-Output "upstreams up: 9001=$ok1 9002=$ok2"
$pp = Start-Process $px -ArgumentList "config-h2.toml" -WindowStyle Hidden -RedirectStandardError ".\hyo2.log" -PassThru
Wait-Port 8080
Start-Sleep -Seconds 3
Run-Bench "h2-1000c" 1000 $true
Run-Bench "h2-3000c" 3000 $true
curl.exe -s http://127.0.0.1:9999/stats
Get-Process | Where-Object { $_.ProcessName -match 'hyo|upstream|bench' } | Stop-Process -Force
Start-Sleep -Milliseconds 600

# ---- H1 stack ----
Write-Output "=== H1 ==="
$ok1 = Start-Up 9001 $false
$ok2 = Start-Up 9002 $false
Write-Output "upstreams up: 9001=$ok1 9002=$ok2"
$pp = Start-Process $px -ArgumentList "config.toml" -WindowStyle Hidden -RedirectStandardError ".\hyo1.log" -PassThru
Wait-Port 8080
Start-Sleep -Seconds 3
Run-Bench "h1-1000c" 1000 $false
curl.exe -s http://127.0.0.1:9999/stats

Get-Process | Where-Object { $_.ProcessName -match 'hyo|upstream|bench' } | Stop-Process -Force
Write-Output "=== done ==="