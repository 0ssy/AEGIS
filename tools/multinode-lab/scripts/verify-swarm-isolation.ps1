param(
  [switch]$SkipExistingOverlayScript
)

. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$labRoot = Get-LabRoot
$repoRoot = Split-Path -Parent (Split-Path -Parent $labRoot)
$ctxA = [string]$config.contexts.A
$ctxB = [string]$config.contexts.B
$evidenceDir = Get-EvidenceDir -Label 'swarm-isolation'
$lines = New-Object System.Collections.Generic.List[string]
$failures = 0

function Check {
  param([string]$Name, [bool]$Ok, [string]$Detail = '')
  $marker = if ($Ok) { 'PASS' } else { 'FAIL' }
  Add-EvidenceLine $lines "$marker $Name $Detail"
  Write-Host "[$marker] $Name $Detail"
  if (-not $Ok) { $script:failures++ }
}

function Get-OverlayName {
  param([string]$Scope)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Scope)
    $hash = $sha.ComputeHash($bytes)
    $hex = -join ($hash | ForEach-Object { $_.ToString('x2') })
    return "aegis-overlay-$($hex.Substring(0, 24))"
  } finally {
    $sha.Dispose()
  }
}

function Ensure-OverlayNetwork {
  param([string]$Scope)
  $name = Get-OverlayName $Scope
  $existing = Invoke-Docker -Arguments @('--context', $ctxA, 'network', 'inspect', $name) -AllowFailure
  if ($existing.ExitCode -eq 0) {
    return $name
  }
  [void](Invoke-Docker -Arguments @(
      '--context', $ctxA, 'network', 'create',
      '--driver', 'overlay', '--attachable', '--internal', '--opt', 'encrypted',
      '--label', 'io.aegis.managed=true', '--label', "io.aegis.scope=$Scope", $name))
  return $name
}

Add-EvidenceLine $lines 'AEGIS multinode lab Swarm/overlay isolation verification'
Add-EvidenceLine $lines "timestamp_utc=$(Get-Date -Format o)"
Add-EvidenceLine $lines ''

try {
  foreach ($key in @('A', 'B')) {
    $ctx = [string]$config.contexts.$key
    $info = Invoke-Docker -Arguments @('--context', $ctx, 'info', '--format', '{{.Name}}|{{.Swarm.LocalNodeState}}|{{.Swarm.NodeAddr}}')
    Add-EvidenceLine $lines "node_$key info=$($info.Output.Trim())"
  }
  $nodes = Invoke-Docker -Arguments @('--context', $ctxA, 'node', 'ls', '--format', '{{.Hostname}}|{{.Status}}|{{.Availability}}|{{.ManagerStatus}}|{{.EngineVersion}}')
  Add-EvidenceLine $lines 'swarm_nodes:'
  foreach ($line in @($nodes.Output -split "`n" | Where-Object { $_.Trim() })) { Add-EvidenceLine $lines "  $line" }
  $nodeLines = @($nodes.Output -split "`n" | Where-Object { $_.Trim() })
  $nodeDetails = @{}
  foreach ($detailKey in @('A', 'B')) {
    $node = Get-NodeConfig $config $detailKey
    $detail = Invoke-Docker -Arguments @('--context', $ctxA, 'node', 'inspect', $node.hostname, '--format', '{{.Status.State}}|{{.Status.Addr}}|{{.Spec.Role}}|{{if .ManagerStatus}}{{.ManagerStatus.Leader}}{{else}}none{{end}}')
    $nodeDetails[$detailKey] = $detail.Output.Trim()
    Add-EvidenceLine $lines "swarm_node_$detailKey detail=$($nodeDetails[$detailKey])"
  }
  $aParts = @($nodeDetails.A -split '\|')
  $bParts = @($nodeDetails.B -split '\|')
  $aDetailOk = ($aParts.Count -eq 4 -and $aParts[0] -eq 'ready' -and $aParts[1] -eq $config.nodes.A.private_ip -and $aParts[2] -eq 'manager' -and $aParts[3] -in @('true', 'false'))
  $bDetailOk = ($bParts.Count -eq 4 -and $bParts[0] -eq 'ready' -and $bParts[1] -eq $config.nodes.B.private_ip -and $bParts[2] -eq 'manager' -and $bParts[3] -in @('true', 'false'))
  $leaderFlags = @($aParts[3], $bParts[3])
  $singleLeader = (@($leaderFlags | Where-Object { $_ -eq 'true' })).Count -eq 1 -and (@($leaderFlags | Where-Object { $_ -eq 'false' })).Count -eq 1
  $aListOk = $nodeLines | Where-Object { $_ -like "$($config.nodes.A.hostname)|Ready|Active|Leader|*" -or $_ -like "$($config.nodes.A.hostname)|Ready|Active|Reachable|*" }
  $bListOk = $nodeLines | Where-Object { $_ -like "$($config.nodes.B.hostname)|Ready|Active|Leader|*" -or $_ -like "$($config.nodes.B.hostname)|Ready|Active|Reachable|*" }
  Check 'Swarm has two ready managers on private addresses with exactly one leader' ($nodeLines.Count -eq 2 -and $aDetailOk -and $bDetailOk -and $singleLeader -and $aListOk -and $bListOk)

  $nameA = Ensure-OverlayNetwork -Scope ([string]$config.projects.A)
  $nameB = Ensure-OverlayNetwork -Scope ([string]$config.projects.B)
  foreach ($item in @(@($nameA, $config.projects.A), @($nameB, $config.projects.B))) {
    $netName = $item[0]
    $scope = $item[1]
    foreach ($key in @('A', 'B')) {
      $ctx = [string]$config.contexts.$key
      $raw = (Invoke-Docker -Arguments @('--context', $ctx, 'network', 'inspect', $netName)).Output
      $net = $raw | ConvertFrom-Json
      $n = @($net)[0]
      $opts = $n.Options
      $labels = $n.Labels
      $encrypted = $false
      if ($opts -and ($opts.PSObject.Properties.Name -contains 'encrypted')) { $encrypted = $true }
      $managed = ($labels.'io.aegis.managed' -eq 'true')
      $scopeLabel = ($labels.'io.aegis.scope' -eq $scope)
      $ok = ($n.Driver -eq 'overlay' -and $n.Scope -eq 'swarm' -and $n.Internal -eq $true -and $n.Attachable -eq $true -and $encrypted -and $managed -and $scopeLabel)
      Add-EvidenceLine $lines "network_inspect context=$ctx network=$netName scope=$scope driver=$($n.Driver) scope_driver=$($n.Scope) internal=$($n.Internal) attachable=$($n.Attachable) encrypted=$encrypted managed=$managed scope_label=$scopeLabel"
      Check "encrypted internal attachable overlay visible on node $key for scope $scope" $ok
    }
  }

  if (-not $SkipExistingOverlayScript) {
    $overlayScript = Join-Path $repoRoot 'scripts\verify_overlay_network.sh'
    if (-not (Test-Path -LiteralPath $overlayScript)) { throw "Missing $overlayScript" }
    $bash = (Get-Command bash.exe -ErrorAction Stop).Source
    $dockerDir = Split-Path -Parent (Get-Command docker.exe -ErrorAction Stop).Source
    $pythonDir = Split-Path -Parent (Get-Command python.exe -ErrorAction Stop).Source
    $oldPath = $env:PATH
    $oldA = $env:AEGIS_NODE_A_CONTEXT
    $oldB = $env:AEGIS_NODE_B_CONTEXT
    $oldScopeA = $env:AEGIS_PROJECT_A_SCOPE
    $oldScopeB = $env:AEGIS_PROJECT_B_SCOPE
    try {
      $env:PATH = "$dockerDir;$pythonDir;$oldPath"
      $env:AEGIS_NODE_A_CONTEXT = $ctxA
      $env:AEGIS_NODE_B_CONTEXT = $ctxB
      $env:AEGIS_PROJECT_A_SCOPE = [string]$config.projects.A
      $env:AEGIS_PROJECT_B_SCOPE = [string]$config.projects.B
      Push-Location $repoRoot
      try {
        $scriptResult = Invoke-Native -FilePath $bash -Arguments @('--noprofile', '--norc', '-c', 'bash scripts/verify_overlay_network.sh') -AllowFailure
      } finally {
        Pop-Location
      }
      Add-EvidenceLine $lines "existing_overlay_script_exit=$($scriptResult.ExitCode)"
      Add-EvidenceLine $lines $scriptResult.Output
      Check 'scripts/verify_overlay_network.sh passes on the two-node lab' ($scriptResult.ExitCode -eq 0)
    } finally {
      $env:PATH = $oldPath
      $env:AEGIS_NODE_A_CONTEXT = $oldA
      $env:AEGIS_NODE_B_CONTEXT = $oldB
      $env:AEGIS_PROJECT_A_SCOPE = $oldScopeA
      $env:AEGIS_PROJECT_B_SCOPE = $oldScopeB
    }
  }

  # Port exposure checks on Windows host and inside guests.
  $hostSwarm = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in @(2377, 7946, 4789) }
  $hostSwarmUdp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in @(7946, 4789) }
  Check 'Swarm ports are not listening on the Windows host' (-not $hostSwarm -and -not $hostSwarmUdp)

  $loopbacks = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in @($config.nodes.A.docker_tls_port, $config.nodes.B.docker_tls_port) }
  $allLoopback = $true
  foreach ($l in $loopbacks) {
    Add-EvidenceLine $lines "host_tls_listener port=$($l.LocalPort) address=$($l.LocalAddress)"
    if ($l.LocalAddress -ne '127.0.0.1') { $allLoopback = $false }
  }
  $listenerPorts = @($loopbacks | ForEach-Object { $_.LocalPort } | Sort-Object -Unique)
  Check 'Docker TLS forwards listen only on 127.0.0.1' ($allLoopback -and $listenerPorts.Count -eq 2)

  $unauthenticatedPublic = Invoke-Docker -Arguments @('-H', "tcp://$($config.nodes.A.private_ip):2376", 'info') -AllowFailure
  Check 'private Docker API is not exposed to Windows host directly' ($unauthenticatedPublic.ExitCode -ne 0)

  foreach ($key in @('A', 'B')) {
    $node = Get-NodeConfig $config $key
    $otherIp = if ($key -eq 'A') { $config.nodes.B.private_ip } else { $config.nodes.A.private_ip }
    $guest = Invoke-Ssh -Config $config -NodeKey $key -Command "set -e; ip -4 -o addr show scope global; ping -c 1 -W 2 $otherIp >/dev/null && echo private_ping_ok; echo '---nft---'; sudo nft list chain inet aegis_lab_filter input; echo '---sockets---'; sudo ss -lntup" -AllowFailure
    Add-EvidenceLine $lines "node_$key guest_check_exit=$($guest.ExitCode)"
    Add-EvidenceLine $lines $guest.Output
    $nft = $guest.Output
    $rulesOk = ($nft -like "*ip saddr $($config.swarm.subnet) tcp dport 2377 accept*" -and
      $nft -like "*ip saddr $($config.swarm.subnet) tcp dport 7946 accept*" -and
      $nft -like "*ip saddr $($config.swarm.subnet) udp dport 7946 accept*" -and
      $nft -like "*ip saddr $($config.swarm.subnet) udp dport 4789 accept*" -and
      $nft -like "*ip saddr $($config.swarm.subnet) ip protocol esp accept*" -and
      $nft -like '*policy drop*')
    Check "node $key guest firewall restricts Swarm ports to $($config.swarm.subnet)" $rulesOk
    Check "node $key can reach $otherIp over private link" ($guest.Output -like '*private_ping_ok*')
  }
} catch {
  Add-EvidenceLine $lines "ERROR $($_.Exception.Message)"
  Write-Host "[FAIL] $($_.Exception.Message)"
  $failures++
} finally {
  $path = Join-Path $evidenceDir 'swarm-isolation.txt'
  Set-Content -LiteralPath $path -Value ($lines -join "`n") -Encoding utf8NoBOM
  Write-Host "Evidence: $path"
}
if ($failures -gt 0) { exit 1 }
exit 0
