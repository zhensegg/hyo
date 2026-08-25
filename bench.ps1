$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Get-Process | Where-Object { $_.ProcessName -match 'hyo|upstream|bench' } | Stop-Process -Force
Start-Sleep -Milliseconds 300

$u1 = Start-Process ".\target\release\examples\upstream.exe" -ArgumentList "127.0.0.1:9001","up1" -WindowStyle Hidden -PassThru
$u2 = Start-Process ".\target\release\examples\upstream.exe" -ArgumentList "127.0.0.1:9002","up2" -WindowStyle Hidden -PassThru
Start-Sleep -Milliseconds 500
$bench = ".\target\release\examples\bench.exe"

function Run-Bench($label, $hostport, $path, $conns, $secs, $threads) {
    $out = & $bench $hostport $path $conns $secs $threads
    Write-Output "[$label] $out"
}

Write-Output "=== baseline: direct upstream ==="
Run-Bench "direct-1c-1t" "127.0.0.1:9001" "/bench" 1 10 1
Run-Bench "direct-256c-8t" "127.0.0.1:9001" "/bench" 256 10 8

Write-Output "=== proxy: 28 workers ==="
$p28 = Start-Process ".\target\release\hyo.exe" -ArgumentList "config.toml" -WindowStyle Hidden -RedirectStandardError ".\hyo.log" -PassThru
Start-Sleep -Seconds 1
Run-Bench "proxy28-1c-1t" "127.0.0.1:8080" "/bench" 1 10 1
Run-Bench "proxy28-1c-28t" "127.0.0.1:8080" "/bench" 1 10 28
Run-Bench "proxy28-256c-1t" "127.0.0.1:8080" "/bench" 256 10 1
Run-Bench "proxy28-256c-8t" "127.0.0.1:8080" "/bench" 256 10 8
Run-Bench "proxy28-256c-28t" "127.0.0.1:8080" "/bench" 256 10 28
Run-Bench "proxy28-1000c-28t" "127.0.0.1:8080" "/bench" 1000 10 28
Write-Output "--- proxy28 /stats ---"
curl.exe -s http://127.0.0.1:9999/stats
Stop-Process -Id $p28.Id -Force
Start-Sleep -Milliseconds 300

Write-Output "=== proxy: 1 worker ==="
(Get-Content ".\config.toml" -Raw).Replace("workers = 0","workers = 1") | Set-Content ".\config1.toml"
$p1 = Start-Process ".\target\release\hyo.exe" -ArgumentList "config1.toml" -WindowStyle Hidden -RedirectStandardError ".\hyo1.log" -PassThru
Start-Sleep -Seconds 1
Run-Bench "proxy1-256c-1t" "127.0.0.1:8080" "/bench" 256 10 1
Run-Bench "proxy1-256c-28t" "127.0.0.1:8080" "/bench" 256 10 28
Run-Bench "proxy1-1000c-28t" "127.0.0.1:8080" "/bench" 1000 10 28
Write-Output "--- proxy1 /stats ---"
curl.exe -s http://127.0.0.1:9999/stats
Stop-Process -Id $p1.Id -Force

Get-Process | Where-Object { $_.ProcessName -match 'hyo|upstream|bench' } | Stop-Process -Force
Write-Output "=== done ==="