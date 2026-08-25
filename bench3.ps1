$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

Get-Process | Where-Object { $_.ProcessName -match 'hyo|upstream|bench' } | Stop-Process -Force
Start-Sleep -Milliseconds 500

cargo clean -p hyo 2>&1 | Out-Null
cargo build --release 2>&1 | Out-Null
cargo build --release --example upstream 2>&1 | Out-Null
cargo build --release --example bench 2>&1 | Out-Null
Write-Output "build done"

$bench = ".\target\release\examples\bench.exe"
$up = ".\target\release\examples\upstream.exe"
$px = ".\target\release\hyo.exe"

function Wait-Port($port) {
    for ($i = 0; $i -lt 20; $i++) {
        $ok = (Test-NetConnection -ComputerName 127.0.0.1 -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded
        if ($ok) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Run-Bench($label, $hostport, $path, $conns, $secs, $threads, $h2) {
    $h2f = if ($h2) { "--h2" } else { "" }
    $out = & $bench $hostport $path $conns $secs $threads $h2f
    Write-Output "[$label] $out"
}

# ---- H2 stack ----
Write-Output "=== H2 ==="
$u1 = Start-Process $up -ArgumentList "--h2","127.0.0.1:9001","up1" -WindowStyle Hidden -PassThru
$u2 = Start-Process $up -ArgumentList "--h2","127.0.0.1:9002","up2" -WindowStyle Hidden -PassThru
Wait-Port 9001 | Out-Null
Wait-Port 9002 | Out-Null
$pp = Start-Process $px -ArgumentList "config-h2.toml" -WindowStyle Hidden -RedirectStandardError ".\hyo2.log" -PassThru
Wait-Port 8080 | Out-Null
Start-Sleep -Seconds 2
Run-Bench "h2-1000c-28t" "127.0.0.1:8080" "/bench" 1000 10 28 $true
Run-Bench "h2-3000c-28t" "127.0.0.1:8080" "/bench" 3000 10 28 $true
Run-Bench "h2-5000c-28t" "127.0.0.1:8080" "/bench" 5000 10 28 $true
Run-Bench "h2-10000c-28t" "127.0.0.1:8080" "/bench" 10000 10 28 $true
Write-Output "--- h2 /stats ---"
curl.exe -s http://127.0.0.1:9999/stats
Get-Process | Where-Object { $_.ProcessName -match 'hyo|upstream|bench' } | Stop-Process -Force
Start-Sleep -Milliseconds 500

# ---- H1 stack ----
Write-Output "=== H1 ==="
$u1 = Start-Process $up -ArgumentList "127.0.0.1:9001","up1" -WindowStyle Hidden -PassThru
$u2 = Start-Process $up -ArgumentList "127.0.0.1:9002","up2" -WindowStyle Hidden -PassThru
Wait-Port 9001 | Out-Null
Wait-Port 9002 | Out-Null
$pp = Start-Process $px -ArgumentList "config.toml" -WindowStyle Hidden -RedirectStandardError ".\hyo1.log" -PassThru
Wait-Port 8080 | Out-Null
Start-Sleep -Seconds 2
Run-Bench "h1-1000c-28t" "127.0.0.1:8080" "/bench" 1000 10 28 $false
Run-Bench "h1-3000c-28t" "127.0.0.1:8080" "/bench" 3000 10 28 $false
Write-Output "--- h1 /stats ---"
curl.exe -s http://127.0.0.1:9999/stats

Get-Process | Where-Object { $_.ProcessName -match 'hyo|upstream|bench' } | Stop-Process -Force
Write-Output "=== done ==="