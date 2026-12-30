param(
  [string]$OutputPath
)

. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$lines = New-Object System.Collections.Generic.List[string]
if (-not $OutputPath) {
  $dir = Get-EvidenceDir -Label 'diagnostics'
  $OutputPath = Join-Path $dir 'diagnostics.txt'
} else {
  Ensure-Directory (Split-Path -Parent $OutputPath)
}

Add-EvidenceLine $lines 'AEGIS multinode lab diagnostics (secret-free)'
Add-EvidenceLine $lines "timestamp_utc=$(Get-Date -Format o)"
Add-EvidenceLine $lines ''
Add-EvidenceLine $lines '== Windows firewall profiles (read-only) =='
try {
  foreach ($p in Get-NetFirewallProfile -ErrorAction Stop) {
    Add-EvidenceLine $lines "profile=$($p.Name) enabled=$($p.Enabled) defaultInbound=$($p.DefaultInboundAction) defaultOutbound=$($p.DefaultOutboundAction)"
  }
} catch {
  Add-EvidenceLine $lines "firewall_query_error=$($_.Exception.Message)"
}
Add-EvidenceLine $lines ''
Add-EvidenceLine $lines '== Docker contexts =='
$ctxList = Invoke-Docker -Arguments @('context', 'ls', '--format', '{{.Name}}|{{.DockerEndpoint}}|{{.Current}}') -AllowFailure
Add-EvidenceLine $lines $ctxList.Output
foreach ($key in @('A', 'B')) {
  $ctx = [string]$config.contexts.$key
  $ep = Invoke-Docker -Arguments @('context', 'inspect', $ctx, '--format', '{{(index .Endpoints "docker").Host}}') -AllowFailure
  Add-EvidenceLine $lines "context_$key=$ctx host=$($ep.Output.Trim())"
}
Add-EvidenceLine $lines ''
Add-EvidenceLine $lines '== Loopback listeners owned by this lab =='
foreach ($port in @(22021, 22022, 23761, 23762, 28021, 28022, 28031, 28032)) {
  $conn = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue
  if ($conn) {
    foreach ($c in $conn) {
      $procInfo = Get-ProcessCommandLine -ProcessId $c.OwningProcess
      Add-EvidenceLine $lines "tcp port=$port address=$($c.LocalAddress) pid=$($c.OwningProcess) name=$($procInfo.Name) cmdline=$($procInfo.CommandLine)"
    }
  } else {
    Add-EvidenceLine $lines "tcp port=$port listening=none"
  }
}

foreach ($key in @('A', 'B')) {
  $node = Get-NodeConfig $config $key
  $ctx = [string]$config.contexts.$key
  $pidValue = Read-PidFile (Get-NodePidPath $key)
  $vmRunning = $false
  if ($pidValue -and (Test-LabVmProcess -NodeKey $key -ProcessId $pidValue)) { $vmRunning = $true }
  Add-EvidenceLine $lines ''
  Add-EvidenceLine $lines "== Node $key ($($node.name)) =="
  Add-EvidenceLine $lines "vm_running=$vmRunning pid=$pidValue"
  $errLog = Join-Path (Get-StateRoot) "logs\node-$($key.ToLowerInvariant())-qemu.err.log"
  if (Test-Path -LiteralPath $errLog) {
    Add-EvidenceLine $lines 'qemu_stderr_tail:'
    foreach ($l in @(Get-Content -LiteralPath $errLog -Tail 15 -ErrorAction SilentlyContinue)) { Add-EvidenceLine $lines "  $l" }
  }
  if ($vmRunning) {
    $guest = Invoke-Ssh -Config $config -NodeKey $key -Command "hostname; cat /etc/machine-id; cat /proc/sys/kernel/random/boot_id; ip -4 -o addr show | awk '{print `$2, `$4}'; docker info --format 'daemon_id={{.ID}} name={{.Name}} root={{.DockerRootDir}} swarm={{.Swarm.LocalNodeState}}'; sudo nft list chain inet aegis_lab_filter input; sudo ss -lntup | grep -E ':(22|2376|2377|7946|4789)\b' || true" -AllowFailure
    Add-EvidenceLine $lines "guest_exit=$($guest.ExitCode)"
    Add-EvidenceLine $lines $guest.Output
    $ping = Invoke-Ssh -Config $config -NodeKey $key -Command "ping -c 2 -W 2 $(if ($key -eq 'A') { $config.nodes.B.private_ip } else { $config.nodes.A.private_ip })" -AllowFailure
    Add-EvidenceLine $lines "private_ping_exit=$($ping.ExitCode)"
  }
  if ($ctx -and (Invoke-Docker -Arguments @('context', 'inspect', $ctx) -AllowFailure).ExitCode -eq 0) {
    $info = Invoke-Docker -Arguments @('--context', $ctx, 'info', '--format', 'daemon_id={{.ID}} name={{.Name}} root={{.DockerRootDir}} swarm={{.Swarm.LocalNodeState}}') -AllowFailure
    Add-EvidenceLine $lines "docker_info_exit=$($info.ExitCode) $($info.Output.Trim())"
    $nodes = Invoke-Docker -Arguments @('--context', $ctx, 'node', 'ls', '--format', '{{.ID}}|{{.Hostname}}|{{.Status}}|{{.Availability}}|{{.ManagerStatus}}|{{.EngineVersion}}') -AllowFailure
    if ($nodes.ExitCode -eq 0) {
      Add-EvidenceLine $lines 'swarm_nodes:'
      Add-EvidenceLine $lines $nodes.Output
    }
    $images = Invoke-Docker -Arguments @('--context', $ctx, 'image', 'ls', '--format', '{{.Repository}}:{{.Tag}}|{{.ID}}') -AllowFailure
    Add-EvidenceLine $lines 'images:'
    Add-EvidenceLine $lines $images.Output
    $containers = Invoke-Docker -Arguments @('--context', $ctx, 'ps', '-a', '--format', '{{.Names}}|{{.Status}}') -AllowFailure
    Add-EvidenceLine $lines 'containers:'
    Add-EvidenceLine $lines $containers.Output
  }
}

Set-Content -LiteralPath $OutputPath -Value ($lines -join "`n") -Encoding utf8NoBOM
Write-Host "Diagnostics saved to $OutputPath"
