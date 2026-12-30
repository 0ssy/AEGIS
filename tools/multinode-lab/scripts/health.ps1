param(
  [int]$TimeoutSeconds = 30
)

. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$failures = 0

function Report-Check {
  param([string]$Name, [bool]$Ok, [string]$Detail = '')
  if ($Ok) {
    Write-Host "[OK]   $Name $Detail"
  } else {
    Write-Host "[FAIL] $Name $Detail"
    $script:failures++
  }
}

foreach ($key in @('A', 'B')) {
  $node = Get-NodeConfig $config $key
  $ctx = [string]$config.contexts.$key
  $pidPath = Get-NodePidPath $key
  $pidValue = Read-PidFile $pidPath
  $vmRunning = $false
  if ($pidValue -and (Test-LabVmProcess -NodeKey $key -ProcessId $pidValue)) { $vmRunning = $true }
  Report-Check "node-$key VM process" $vmRunning "pid=$pidValue"

  $seedPid = Read-PidFile (Get-SeedPidPath $key)
  $seedRunning = $false
  if ($seedPid -and (Test-SeedProcess -NodeKey $key -ProcessId $seedPid -Port $node.seed_port)) { $seedRunning = $true }
  Report-Check "node-$key cloud-init seed server" ($seedRunning -and (Test-TcpLoopback -Port $node.seed_port)) "pid=$seedPid port=$($node.seed_port)"

  $ctxExists = (Invoke-Docker -Arguments @('context', 'inspect', $ctx) -AllowFailure).ExitCode -eq 0
  Report-Check "context $ctx" $ctxExists
  if (-not $ctxExists) { continue }

  $endpoint = ''
  $ep = Invoke-Docker -Arguments @('context', 'inspect', $ctx, '--format', '{{(index .Endpoints "docker").Host}}') -AllowFailure
  if ($ep.ExitCode -eq 0) { $endpoint = $ep.Output.Trim() }
  Report-Check "node-$key context endpoint" ($endpoint -eq "tcp://127.0.0.1:$($node.docker_tls_port)") $endpoint

  $sshOk = $false
  if ($vmRunning) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
      $r = Invoke-Ssh -Config $config -NodeKey $key -Command 'true' -AllowFailure
      if ($r.ExitCode -eq 0) { $sshOk = $true; break }
      Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
  }
  Report-Check "node-$key guest SSH" $sshOk

  $dockerOk = $false
  $daemonId = ''
  $swarmState = ''
  if ($ctxExists) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
      $info = Invoke-Docker -Arguments @('--context', $ctx, 'info', '--format', '{{.ID}}|{{.Swarm.LocalNodeState}}') -AllowFailure
      if ($info.ExitCode -eq 0) {
        $parts = $info.Output.Trim() -split '\|'
        if ($parts.Count -ge 2) {
          $daemonId = $parts[0]
          $swarmState = $parts[1]
          $dockerOk = $true
          break
        }
      }
      Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
  }
  Report-Check "node-$key Docker Engine over mutual TLS" $dockerOk "daemon_id=$daemonId"
  Report-Check "node-$key Swarm active" ($swarmState -eq 'active') "state=$swarmState"
}

if ($failures -gt 0) {
  Write-Host "Health check failed with $failures failure(s)."
  exit 1
}
Write-Host 'Health check passed.'
exit 0
