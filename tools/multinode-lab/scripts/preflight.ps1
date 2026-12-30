. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$failures = 0
function Check {
  param([string]$Name, [bool]$Ok, [string]$Detail = '')
  if ($Ok) { Write-Host "[OK]   $Name $Detail" } else { Write-Host "[FAIL] $Name $Detail"; $script:failures++ }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$id
Check 'elevation (not required for lab operations)' $true "admin=$($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
Check 'QEMU executable' (Test-Path -LiteralPath $config.qemu.executable) $config.qemu.executable
Check 'qemu-img executable' (Test-Path -LiteralPath $config.qemu.qemu_img) $config.qemu.qemu_img
Check 'docker CLI' ([bool](Get-Command docker.exe -ErrorAction SilentlyContinue))
Check 'python' ([bool](Get-Command python.exe -ErrorAction SilentlyContinue))
Check 'ssh.exe' (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'))
Check 'scp.exe' (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\OpenSSH\scp.exe'))

$os = Get-CimInstance Win32_OperatingSystem
$freeMemMb = [math]::Round($os.FreePhysicalMemory / 1024)
Check 'available physical memory >= 5120 MB' ($freeMemMb -ge 5120) "free_mb=$freeMemMb total_mb=$([math]::Round($os.TotalVisibleMemorySize / 1024))"
$freeDiskGb = [math]::Round((Get-PSDrive C).Free / 1GB, 2)
Check 'C: free space >= 8 GB' ($freeDiskGb -ge 8) "free_gb=$freeDiskGb"

foreach ($profile in Get-NetFirewallProfile) {
  Check "Windows Firewall $($profile.Name) enabled" ([bool]$profile.Enabled) "enabled=$($profile.Enabled)"
}
$ctxA = Invoke-Docker -Arguments @('context', 'inspect', [string]$config.contexts.A) -AllowFailure
$ctxB = Invoke-Docker -Arguments @('context', 'inspect', [string]$config.contexts.B) -AllowFailure
Check "context $($config.contexts.A) absent" ($ctxA.ExitCode -ne 0)
Check "context $($config.contexts.B) absent" ($ctxB.ExitCode -ne 0)
$labProcs = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'qemu-system*' -and $_.CommandLine -like '*aegis-multinode-lab*' })
Check 'no lab QEMU process running' ($labProcs.Count -eq 0) "count=$($labProcs.Count)"
$state = Get-StateRoot
Check 'no existing lab state' (-not (Test-Path -LiteralPath $state)) $state

foreach ($port in @(22021, 22022, 23761, 23762, 28021, 28022, 28031, 28032)) {
  $tcp = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue
  $udp = Get-NetUDPEndpoint -LocalPort $port -ErrorAction SilentlyContinue
  Check "port $port unused" (-not $tcp -and -not $udp)
}

foreach ($name in @('base_image.url', 'base_image.sha256sums_url')) {
  $url = if ($name -eq 'base_image.url') { $config.base_image.url } else { $config.base_image.sha256sums_url }
  try {
    $r = Invoke-WebRequest -Uri $url -Method Head -TimeoutSec 20 -UseBasicParsing -ErrorAction Stop
    Check "reachable $name" ($r.StatusCode -eq 200) "HTTP $($r.StatusCode)"
  } catch {
    # Some mirrors reject HEAD; report without failing preflight.
    Write-Host "[WARN] reachability check $name failed: $($_.Exception.Message)"
  }
}

if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  try {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -ErrorAction Stop
    Check 'HypervisorPlatform feature enabled' ($feature.State -eq 'Enabled') "state=$($feature.State)"
  } catch {
    Write-Host "[WARN] could not query HypervisorPlatform feature: $($_.Exception.Message)"
  }
} else {
  Write-Host '[INFO] HypervisorPlatform feature query skipped (requires elevation); WHPX is probed at provisioning.'
}

if ($config.qemu.accel -eq 'whpx') {
  $out = Join-Path $env:TEMP 'aegis-multinode-lab-preflight-whpx.out'
  $err = Join-Path $env:TEMP 'aegis-multinode-lab-preflight-whpx.err'
  Remove-Item -LiteralPath $out, $err -Force -ErrorAction SilentlyContinue
  $probe = Start-Process -FilePath $config.qemu.executable -ArgumentList @('-accel', 'whpx', '-machine', 'q35', '-m', '64', '-display', 'none', '-nodefaults', '-S') -WindowStyle Hidden -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
  Start-Sleep -Seconds 2
  if ($probe.HasExited) {
    $msg = (Get-Content -Raw -LiteralPath $err -ErrorAction SilentlyContinue)
    Check 'QEMU WHPX acceleration' $false $msg.Trim()
  } else {
    Stop-Process -Id $probe.Id -Force
    Check 'QEMU WHPX acceleration' $true
  }
}

if ($failures -gt 0) {
  Write-Host "Preflight failed with $failures blocking issue(s)."
  exit 1
}
Write-Host 'Preflight passed.'
exit 0
