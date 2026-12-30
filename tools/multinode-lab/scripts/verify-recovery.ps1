. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$ctxA = [string]$config.contexts.A
$ctxB = [string]$config.contexts.B
$evidenceDir = Get-EvidenceDir -Label 'recovery'
$lines = New-Object System.Collections.Generic.List[string]
$failures = 0

function Check {
  param([string]$Name, [bool]$Ok, [string]$Detail = '')
  $marker = if ($Ok) { 'PASS' } else { 'FAIL' }
  Add-EvidenceLine $lines "$marker $Name $Detail"
  Write-Host "[$marker] $Name $Detail"
  if (-not $Ok) { $script:failures++ }
}

$nameA = 'aegis-multinode-lab-recovery-a'
$nameB = 'aegis-multinode-lab-recovery-b'

try {
  Add-EvidenceLine $lines 'AEGIS multinode lab failure/recovery verification'
  Add-EvidenceLine $lines "timestamp_utc=$(Get-Date -Format o)"
  Add-EvidenceLine $lines ''

  $beforeA = (Invoke-Docker -Arguments @('--context', $ctxA, 'info', '--format', '{{.ID}}')).Output.Trim()
  $beforeB = (Invoke-Docker -Arguments @('--context', $ctxB, 'info', '--format', '{{.ID}}')).Output.Trim()
  Add-EvidenceLine $lines "before daemon_id_a=$beforeA daemon_id_b=$beforeB"
  foreach ($pair in @(@($ctxA, $nameA), @($ctxB, $nameB), @($ctxA, $nameB), @($ctxB, $nameA))) {
    [void](Invoke-Docker -Arguments @('--context', $pair[0], 'rm', '-f', $pair[1]) -AllowFailure)
  }
  [void](Invoke-Docker -Arguments @('--context', $ctxA, 'run', '-d', '--name', $nameA, '--restart=always', 'busybox:1.36', 'sleep', '900'))
  [void](Invoke-Docker -Arguments @('--context', $ctxB, 'run', '-d', '--name', $nameB, '--restart=always', 'busybox:1.36', 'sleep', '900'))
  Check 'marker workloads running on both nodes before failure' (
    (Invoke-Docker -Arguments @('--context', $ctxA, 'inspect', '-f', '{{.State.Running}}', $nameA)).Output.Trim() -eq 'true' -and
    (Invoke-Docker -Arguments @('--context', $ctxB, 'inspect', '-f', '{{.State.Running}}', $nameB)).Output.Trim() -eq 'true')

  Write-Step 'Stopping node A only and checking that node B remains healthy.'
  & (Join-Path $PSScriptRoot 'stop.ps1') -Node A
  $aDown = (Invoke-Docker -Arguments @('--context', $ctxA, 'info') -AllowFailure).ExitCode -ne 0
  $bUp = (Invoke-Docker -Arguments @('--context', $ctxB, 'info', '--format', '{{.ID}}') -AllowFailure)
  $bContainerUp = (Invoke-Docker -Arguments @('--context', $ctxB, 'inspect', '-f', '{{.State.Running}}', $nameB) -AllowFailure)
  Add-EvidenceLine $lines "node_a_down_exit=0 a_unreachable=$aDown"
  Add-EvidenceLine $lines "node_b_while_a_down_exit=$($bUp.ExitCode) daemon_id=$($bUp.Output.Trim()) container_running=$($bContainerUp.Output.Trim())"
  Check 'node A daemon unavailable after node A stop' $aDown
  Check 'node B daemon and workload unaffected while node A is stopped' ($bUp.ExitCode -eq 0 -and $bContainerUp.Output.Trim() -eq 'true')

  Write-Step 'Restarting node A and waiting for recovery.'
  & (Join-Path $PSScriptRoot 'start.ps1') -Node A
  if (-not (Wait-NodeSsh -Config $config -NodeKey A -TimeoutSeconds 240)) { throw 'Node A SSH did not return after restart.' }
  $healthy = $false
  for ($i = 0; $i -lt 90; $i++) {
    $infoA = Invoke-Docker -Arguments @('--context', $ctxA, 'info', '--format', '{{.Swarm.LocalNodeState}}|{{.ID}}') -AllowFailure
    $cA = Invoke-Docker -Arguments @('--context', $ctxA, 'inspect', '-f', '{{.State.Running}}', $nameA) -AllowFailure
    $nodeList = Invoke-Docker -Arguments @('--context', $ctxA, 'node', 'ls', '--format', '{{.Hostname}}|{{.Status}}|{{.Availability}}') -AllowFailure
    if ($infoA.ExitCode -eq 0 -and $infoA.Output.Trim() -like 'active|*' -and $cA.ExitCode -eq 0 -and $cA.Output.Trim() -eq 'true' -and $nodeList.Output -like "*$($config.nodes.A.hostname)|Ready|Active*" -and $nodeList.Output -like "*$($config.nodes.B.hostname)|Ready|Active*") {
      $healthy = $true
      break
    }
    Start-Sleep -Seconds 2
  }
  $afterA = (Invoke-Docker -Arguments @('--context', $ctxA, 'info', '--format', '{{.ID}}')).Output.Trim()
  $cB = (Invoke-Docker -Arguments @('--context', $ctxB, 'inspect', '-f', '{{.State.Running}}', $nameB) -AllowFailure).Output.Trim()
  Add-EvidenceLine $lines "after daemon_id_a=$afterA daemon_id_b=$beforeB node_b_container_running=$cB"
  Check 'node A daemon and Swarm recovered after restart' $healthy
  Check 'node B workload stayed healthy throughout node A restart' ($cB -eq 'true')
  Check 'node A daemon ID persisted across VM restart' ($afterA -eq $beforeA) "before=$beforeA after=$afterA"

  Write-Step 'Re-running Swarm/overlay verification after recovery.'
  $pwsh = (Get-Process -Id $PID).Path
  $verify = Invoke-Native -FilePath $pwsh -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'verify-swarm-isolation.ps1')) -AllowFailure
  Add-EvidenceLine $lines $verify.Output
  Check 'cross-node overlay verification passed after recovery' ($verify.ExitCode -eq 0)
} catch {
  Add-EvidenceLine $lines "ERROR $($_.Exception.Message)"
  Write-Host "[FAIL] $($_.Exception.Message)"
  $failures++
} finally {
  [void](Invoke-Docker -Arguments @('--context', $ctxA, 'rm', '-f', $nameA) -AllowFailure)
  [void](Invoke-Docker -Arguments @('--context', $ctxB, 'rm', '-f', $nameB) -AllowFailure)
  $path = Join-Path $evidenceDir 'recovery.txt'
  Set-Content -LiteralPath $path -Value ($lines -join "`n") -Encoding utf8NoBOM
  Write-Host "Evidence: $path"
}
if ($failures -gt 0) { exit 1 }
exit 0
