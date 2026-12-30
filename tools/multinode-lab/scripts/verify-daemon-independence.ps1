. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$ctxA = [string]$config.contexts.A
$ctxB = [string]$config.contexts.B
$evidenceDir = Get-EvidenceDir -Label 'daemon-independence'
$lines = New-Object System.Collections.Generic.List[string]
$failures = 0

function Check {
  param([string]$Name, [bool]$Ok, [string]$Detail = '')
  $marker = if ($Ok) { 'PASS' } else { 'FAIL' }
  Add-EvidenceLine $lines "$marker $Name $Detail"
  Write-Host "[$marker] $Name $Detail"
  if (-not $Ok) { $script:failures++ }
}

Add-EvidenceLine $lines 'AEGIS multinode lab daemon independence verification'
Add-EvidenceLine $lines "timestamp_utc=$(Get-Date -Format o)"
Add-EvidenceLine $lines ''

try {
  $info = @{}
  foreach ($key in @('A', 'B')) {
    $ctx = [string]$config.contexts.$key
    $node = Get-NodeConfig $config $key
    $fmt = '{{.ID}}|{{.Name}}|{{.DockerRootDir}}|{{.ServerVersion}}|{{.KernelVersion}}|{{.OperatingSystem}}|{{.Swarm.LocalNodeState}}|{{.Swarm.NodeID}}|{{.Swarm.NodeAddr}}|{{.Swarm.ControlAvailable}}'
    $r = Invoke-Docker -Arguments @('--context', $ctx, 'info', '--format', $fmt)
    $parts = $r.Output.Trim() -split '\|'
    $info[$key] = [pscustomobject]@{
      Context = $ctx
      Endpoint = (Invoke-Docker -Arguments @('context', 'inspect', $ctx, '--format', '{{(index .Endpoints "docker").Host}}')).Output.Trim()
      DaemonId = $parts[0]
      Name = $parts[1]
      DataRoot = $parts[2]
      ServerVersion = $parts[3]
      Kernel = $parts[4]
      OS = $parts[5]
      SwarmState = $parts[6]
      SwarmNodeId = $parts[7]
      SwarmNodeAddr = $parts[8]
      ControlAvailable = $parts[9]
    }
    $identity = Invoke-Ssh -Config $config -NodeKey $key -Command "hostname; cat /etc/machine-id; cat /proc/sys/kernel/random/boot_id; ip -4 -o addr show scope global | awk '{print `$2, `$4}'"
    Add-EvidenceLine $lines "node_$key hostname=$($node.hostname) expected_private_ip=$($node.private_ip) expected_data_root=$($node.data_root)"
    Add-EvidenceLine $lines "node_$key context=$ctx endpoint=$($info[$key].Endpoint)"
    Add-EvidenceLine $lines "node_$key docker_info: daemon_id=$($info[$key].DaemonId) name=$($info[$key].Name) data_root=$($info[$key].DataRoot) server=$($info[$key].ServerVersion) kernel=$($info[$key].Kernel) os=$($info[$key].OS) swarm=$($info[$key].SwarmState) swarm_node_id=$($info[$key].SwarmNodeId) swarm_node_addr=$($info[$key].SwarmNodeAddr) control_available=$($info[$key].ControlAvailable)"
    Add-EvidenceLine $lines "node_$key guest_identity:"
    foreach ($line in @($identity.Output -split "`n" | Where-Object { $_.Trim() })) { Add-EvidenceLine $lines "  $line" }
    $info[$key] | Add-Member -NotePropertyName GuestIdentityRaw -NotePropertyValue $identity.Output.Trim()
  }

  Check 'context endpoints differ' ($info.A.Endpoint -ne $info.B.Endpoint) "$($info.A.Endpoint) vs $($info.B.Endpoint)"
  Check 'daemon IDs differ' ($info.A.DaemonId -ne $info.B.DaemonId) "$($info.A.DaemonId) vs $($info.B.DaemonId)"
  Check 'daemon names differ and match hostnames' ($info.A.Name -eq $config.nodes.A.hostname -and $info.B.Name -eq $config.nodes.B.hostname -and $info.A.Name -ne $info.B.Name) "$($info.A.Name) vs $($info.B.Name)"
  Check 'Docker data roots are separate' ($info.A.DataRoot -ne $info.B.DataRoot -and $info.A.DataRoot -eq $config.nodes.A.data_root -and $info.B.DataRoot -eq $config.nodes.B.data_root) "$($info.A.DataRoot) vs $($info.B.DataRoot)"
  Check 'Swarm active on both independent daemons' ($info.A.SwarmState -eq 'active' -and $info.B.SwarmState -eq 'active') "$($info.A.SwarmState) / $($info.B.SwarmState)"
  Check 'Swarm node IDs differ' ($info.A.SwarmNodeId -ne $info.B.SwarmNodeId) "$($info.A.SwarmNodeId) vs $($info.B.SwarmNodeId)"
  Check 'Swarm advertise addresses are private per-node addresses' ($info.A.SwarmNodeAddr -eq $config.nodes.A.private_ip -and $info.B.SwarmNodeAddr -eq $config.nodes.B.private_ip) "$($info.A.SwarmNodeAddr) / $($info.B.SwarmNodeAddr)"
  $guestPartsA = @($info.A.GuestIdentityRaw -split "`n")
  $guestPartsB = @($info.B.GuestIdentityRaw -split "`n")
  Check 'guest machine IDs differ' ($guestPartsA[1] -ne $guestPartsB[1]) "$($guestPartsA[1]) vs $($guestPartsB[1])"
  Check 'guest boot IDs differ' ($guestPartsA[2] -ne $guestPartsB[2]) "$($guestPartsA[2]) vs $($guestPartsB[2])"
  Check 'private IPs configured on separate private NICs' ($info.A.GuestIdentityRaw -like "*enp0s3 $($config.nodes.A.private_ip)/24*" -and $info.B.GuestIdentityRaw -like "*enp0s3 $($config.nodes.B.private_ip)/24*" -and $info.A.GuestIdentityRaw -like "*enp0s2 10.0.2.15/24*" -and $info.B.GuestIdentityRaw -like "*enp0s2 10.0.2.15/24*")

  # Unauthenticated TLS client must be rejected; Docker API is not open.
  $ca = (Join-Path (Get-StateRoot) 'certs\ca.crt')
  $noAuth = @{}
  foreach ($key in @('A', 'B')) {
    $ctx = [string]$config.contexts.$key
    $node = Get-NodeConfig $config $key
    $r = Invoke-Docker -Arguments @('-H', "tcp://127.0.0.1:$($node.docker_tls_port)", '--tlsverify', "--tlscacert=$ca", 'info') -AllowFailure
    $noAuth[$key] = ($r.ExitCode -ne 0)
    Add-EvidenceLine $lines "node_$key unauthenticated_tls_probe_exit=$($r.ExitCode) rejected=$($noAuth[$key])"
  }
  Check 'unauthorized Docker API clients rejected on both nodes' ($noAuth.A -and $noAuth.B)

  # Inventory isolation using lab-prefixed containers.
  $nameA = 'aegis-multinode-lab-independence-a'
  $nameB = 'aegis-multinode-lab-independence-b'
  try {
    foreach ($pair in @(@($ctxA, $nameA), @($ctxB, $nameB), @($ctxA, $nameB), @($ctxB, $nameA))) {
      [void](Invoke-Docker -Arguments @('--context', $pair[0], 'rm', '-f', $pair[1]) -AllowFailure)
    }
    $runA = Invoke-Docker -Arguments @('--context', $ctxA, 'run', '-d', '--name', $nameA, 'busybox:1.36', 'sleep', '180')
    $runB = Invoke-Docker -Arguments @('--context', $ctxB, 'run', '-d', '--name', $nameB, 'busybox:1.36', 'sleep', '180')
    Add-EvidenceLine $lines "created_container_a_id=$($runA.Output.Trim()) on context=$ctxA"
    Add-EvidenceLine $lines "created_container_b_id=$($runB.Output.Trim()) on context=$ctxB"
    Check 'containers created independently with distinct IDs' ($runA.Output.Trim() -ne $runB.Output.Trim())
    $seenAOnB = (Invoke-Docker -Arguments @('--context', $ctxB, 'container', 'inspect', $nameA) -AllowFailure).ExitCode -eq 0
    $seenBOnA = (Invoke-Docker -Arguments @('--context', $ctxA, 'container', 'inspect', $nameB) -AllowFailure).ExitCode -eq 0
    $seenAOnA = (Invoke-Docker -Arguments @('--context', $ctxA, 'container', 'inspect', $nameA) -AllowFailure).ExitCode -eq 0
    $seenBOnB = (Invoke-Docker -Arguments @('--context', $ctxB, 'container', 'inspect', $nameB) -AllowFailure).ExitCode -eq 0
    Add-EvidenceLine $lines "inventory_probe: seen_a_on_a=$seenAOnA seen_a_on_b=$seenAOnB seen_b_on_b=$seenBOnB seen_b_on_a=$seenBOnA"
    Check 'container on A exists only on A' ($seenAOnA -and -not $seenAOnB)
    Check 'container on B exists only on B' ($seenBOnB -and -not $seenBOnA)
  } finally {
    [void](Invoke-Docker -Arguments @('--context', $ctxA, 'rm', '-f', $nameA) -AllowFailure)
    [void](Invoke-Docker -Arguments @('--context', $ctxB, 'rm', '-f', $nameB) -AllowFailure)
  }
} catch {
  Add-EvidenceLine $lines "ERROR $($_.Exception.Message)"
  Write-Host "[FAIL] $($_.Exception.Message)"
  $failures++
} finally {
  $path = Join-Path $evidenceDir 'daemon-independence.txt'
  Set-Content -LiteralPath $path -Value ($lines -join "`n") -Encoding utf8NoBOM
  Write-Host "Evidence: $path"
}
if ($failures -gt 0) { exit 1 }
exit 0
