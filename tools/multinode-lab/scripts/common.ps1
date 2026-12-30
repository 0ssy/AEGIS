Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:LabRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$script:StateRoot = Join-Path $script:LabRoot '.state'

function Get-LabRoot { return $script:LabRoot }
function Get-StateRoot { return $script:StateRoot }

function Get-LabConfig {
  $path = Join-Path $script:LabRoot 'config\lab.json'
  return (Get-Content -Raw -LiteralPath $path | ConvertFrom-Json)
}

function Get-NodeConfig {
  param($Config, [string]$NodeKey)
  $key = $NodeKey.ToUpperInvariant()
  if ($key -notin @('A', 'B')) { throw "Unknown node key '$NodeKey' (expected A or B)." }
  return $Config.nodes.$key
}

function Write-Step {
  param([string]$Message)
  Write-Host "[$(Get-Date -Format 'HH:mm:ss')] $Message"
}

function Get-SshPath {
  $path = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
  if (-not (Test-Path -LiteralPath $path)) { throw "ssh.exe not found at $path" }
  return $path
}

function Get-ScpPath {
  $path = Join-Path $env:SystemRoot 'System32\OpenSSH\scp.exe'
  if (-not (Test-Path -LiteralPath $path)) { throw "scp.exe not found at $path" }
  return $path
}

function Get-SshKeygenPath {
  $path = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-keygen.exe'
  if (-not (Test-Path -LiteralPath $path)) { throw "ssh-keygen.exe not found at $path" }
  return $path
}

function Get-NodeStatePath {
  param([string]$NodeKey, [string]$Leaf)
  return (Join-Path $script:StateRoot (Join-Path "node-$($NodeKey.ToLowerInvariant())" $Leaf))
}

function Get-NodeVMDisk {
  param([string]$NodeKey)
  return (Join-Path $script:StateRoot "vm\node-$($NodeKey.ToLowerInvariant()).qcow2")
}

function Get-NodePidPath {
  param([string]$NodeKey)
  return (Join-Path $script:StateRoot "pids\node-$($NodeKey.ToLowerInvariant()).pid")
}

function Get-SeedPidPath {
  param([string]$NodeKey)
  return (Join-Path $script:StateRoot "pids\seed-$($NodeKey.ToLowerInvariant()).pid")
}

function Get-NodeKnownHosts {
  return (Join-Path $script:StateRoot 'ssh\known_hosts')
}

function Get-NodeSshKey {
  param([string]$NodeKey)
  return (Join-Path $script:StateRoot "ssh\node-$($NodeKey.ToLowerInvariant())_ed25519")
}

function Get-NodeSeedDir {
  param([string]$NodeKey)
  return (Join-Path $script:StateRoot "cloud-init\node-$($NodeKey.ToLowerInvariant())")
}

function Get-NodeCertDir {
  param([string]$NodeKey)
  return (Join-Path $script:StateRoot "certs\$($NodeKey.ToLowerInvariant())")
}

function Invoke-Native {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [string[]]$Arguments = @(),
    [switch]$AllowFailure
  )
  $old = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $lines = & $FilePath @Arguments 2>&1 | ForEach-Object { $_.ToString() }
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $old
  }
  $text = ($lines -join "`n")
  if (-not $AllowFailure -and $code -ne 0) {
    throw "Command failed ($code): $FilePath $($Arguments -join ' ')`n$text"
  }
  return [pscustomobject]@{ ExitCode = $code; Output = $text }
}

function Invoke-Docker {
  param([string[]]$Arguments, [switch]$AllowFailure)
  $docker = (Get-Command docker.exe -ErrorAction Stop).Source
  return (Invoke-Native -FilePath $docker -Arguments $Arguments -AllowFailure:$AllowFailure)
}

function Invoke-Ssh {
  param(
    $Config,
    [string]$NodeKey,
    [string]$Command,
    [switch]$AllowFailure
  )
  $node = Get-NodeConfig $Config $NodeKey
  $ssh = Get-SshPath
  $key = Get-NodeSshKey $NodeKey
  $known = Get-NodeKnownHosts
  $argsList = @(
    '-i', $key,
    '-p', [string]$node.ssh_port,
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', "UserKnownHostsFile=$known",
    '-o', 'LogLevel=ERROR',
    '-o', 'ConnectTimeout=10',
    '-o', 'ServerAliveInterval=5',
    '-o', 'ServerAliveCountMax=3',
    'aegis@127.0.0.1',
    $Command
  )
  return (Invoke-Native -FilePath $ssh -Arguments $argsList -AllowFailure:$AllowFailure)
}

function Copy-ToGuest {
  param($Config, [string]$NodeKey, [string]$LocalPath, [string]$RemotePath)
  $node = Get-NodeConfig $Config $NodeKey
  $scp = Get-ScpPath
  $key = Get-NodeSshKey $NodeKey
  $known = Get-NodeKnownHosts
  $argsList = @(
    '-i', $key,
    '-P', [string]$node.ssh_port,
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', "UserKnownHostsFile=$known",
    '-o', 'LogLevel=ERROR',
    '-o', 'ConnectTimeout=10',
    $LocalPath,
    "aegis@127.0.0.1:$RemotePath"
  )
  return (Invoke-Native -FilePath $scp -Arguments $argsList)
}

function Test-TcpLoopback {
  param([int]$Port, [int]$TimeoutMs = 300)
  $client = $null
  try {
    $client = [System.Net.Sockets.TcpClient]::new()
    $task = $client.ConnectAsync('127.0.0.1', $Port)
    if ($task.Wait($TimeoutMs) -and $client.Connected) { return $true }
    return $false
  } catch {
    return $false
  } finally {
    if ($client) { $client.Dispose() }
  }
}

function Get-ProcessCommandLine {
  param([int]$ProcessId)
  try {
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $ProcessId" -ErrorAction Stop
    if ($null -eq $proc) { return $null }
    return [pscustomobject]@{ Name = $proc.Name; CommandLine = [string]$proc.CommandLine }
  } catch {
    return $null
  }
}

function Test-LabVmProcess {
  param([string]$NodeKey, [int]$ProcessId)
  $info = Get-ProcessCommandLine -ProcessId $ProcessId
  if ($null -eq $info) { return $false }
  if ($info.Name -notlike 'qemu-system*') { return $false }
  $nameMarker = "aegis-multinode-lab-node-$($NodeKey.ToLowerInvariant())"
  return ($info.CommandLine -like "*$nameMarker*" -and $info.CommandLine -like '*multinode-lab*')
}

function Test-SeedProcess {
  param([string]$NodeKey, [int]$ProcessId, [int]$Port)
  $info = Get-ProcessCommandLine -ProcessId $ProcessId
  if ($null -eq $info) { return $false }
  if ($info.Name -notlike 'python*') { return $false }
  return ($info.CommandLine -like '*http.server*' -and $info.CommandLine -like "*$Port*" -and $info.CommandLine -like '*multinode-lab*')
}

function Read-PidFile {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path)) { return $null }
  $text = (Get-Content -Raw -LiteralPath $Path -ErrorAction SilentlyContinue)
  if (-not $text) { return $null }
  $value = 0
  if ([int]::TryParse($text.Trim(), [ref]$value)) { return $value }
  return $null
}

function Ensure-Directory {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path)) {
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
  }
}

function Start-SeedServer {
  param($Config, [string]$NodeKey)
  $node = Get-NodeConfig $Config $NodeKey
  $seedDir = Get-NodeSeedDir $NodeKey
  if (-not (Test-Path -LiteralPath (Join-Path $seedDir 'user-data'))) {
    throw "Missing cloud-init seed directory: $seedDir"
  }
  Ensure-Directory (Join-Path $script:StateRoot 'pids')
  Ensure-Directory (Join-Path $script:StateRoot 'logs')
  $pidPath = Get-SeedPidPath $NodeKey
  $existing = Read-PidFile $pidPath
  if ($existing -and (Test-SeedProcess -NodeKey $NodeKey -ProcessId $existing -Port $node.seed_port)) {
    if (Test-TcpLoopback -Port $node.seed_port) {
      return $existing
    }
  }
  if (Test-TcpLoopback -Port $node.seed_port) {
    throw "Port $($node.seed_port) is already in use by a process not owned by this lab."
  }
  $python = (Get-Command python.exe -ErrorAction Stop).Source
  $outLog = Join-Path $script:StateRoot "logs\seed-$($NodeKey.ToLowerInvariant()).out.log"
  $errLog = Join-Path $script:StateRoot "logs\seed-$($NodeKey.ToLowerInvariant()).err.log"
  $proc = Start-Process -FilePath $python -ArgumentList @('-m', 'http.server', [string]$node.seed_port, '--bind', '127.0.0.1', '--directory', $seedDir) -WorkingDirectory $seedDir -WindowStyle Hidden -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog
  Set-Content -LiteralPath $pidPath -Value ([string]$proc.Id) -NoNewline -Encoding ascii
  for ($i = 0; $i -lt 40; $i++) {
    if (Test-TcpLoopback -Port $node.seed_port) { return $proc.Id }
    if ($proc.HasExited) { break }
    Start-Sleep -Milliseconds 250
  }
  throw "Cloud-init seed HTTP server for node $NodeKey failed to start on port $($node.seed_port)."
}

function Stop-SeedServer {
  param($Config, [string]$NodeKey)
  $node = Get-NodeConfig $Config $NodeKey
  $pidPath = Get-SeedPidPath $NodeKey
  $existing = Read-PidFile $pidPath
  if ($existing -and (Test-SeedProcess -NodeKey $NodeKey -ProcessId $existing -Port $node.seed_port)) {
    Stop-Process -Id $existing -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path -LiteralPath $pidPath) { Remove-Item -LiteralPath $pidPath -Force }
}

function Start-LabVm {
  param($Config, [string]$NodeKey)
  $node = Get-NodeConfig $Config $NodeKey
  $disk = Get-NodeVMDisk $NodeKey
  if (-not (Test-Path -LiteralPath $disk)) { throw "Missing VM disk $disk. Run provision.ps1 first." }
  Ensure-Directory (Join-Path $script:StateRoot 'pids')
  Ensure-Directory (Join-Path $script:StateRoot 'logs')
  $pidPath = Get-NodePidPath $NodeKey
  $existing = Read-PidFile $pidPath
  if ($existing -and (Test-LabVmProcess -NodeKey $NodeKey -ProcessId $existing)) {
    Write-Step "Node $NodeKey already running (PID $existing)."
    return $existing
  }
  if (Test-Path -LiteralPath $pidPath) { Remove-Item -LiteralPath $pidPath -Force }

  $qemu = $Config.qemu.executable
  if (-not (Test-Path -LiteralPath $qemu)) { throw "QEMU executable not found: $qemu" }
  $diskFwd = $disk -replace '\\', '/'
  $serialLog = (Join-Path $script:StateRoot "logs\node-$($NodeKey.ToLowerInvariant())-serial.log") -replace '\\', '/'
  $outLog = Join-Path $script:StateRoot "logs\node-$($NodeKey.ToLowerInvariant())-qemu.out.log"
  $errLog = Join-Path $script:StateRoot "logs\node-$($NodeKey.ToLowerInvariant())-qemu.err.log"
  $peerKey = if ($NodeKey -eq 'A') { 'B' } else { 'A' }
  $localUdp = [int]$Config.private_network.udp_ports.$NodeKey
  $peerUdp = [int]$Config.private_network.udp_ports.$peerKey
  $privateNetdev = "socket,id=priv0,udp=127.0.0.1:$peerUdp,localaddr=127.0.0.1:$localUdp"
  $smbios = "type=1,serial=ds=nocloud;s=http://10.0.2.2:$($node.seed_port)/"
  $argsList = @(
    '-accel', [string]$Config.qemu.accel,
    '-machine', [string]$Config.qemu.machine,
    '-cpu', [string]$Config.qemu.cpu,
    '-smp', [string]$Config.qemu.cpus,
    '-m', [string]$Config.qemu.memory_mb,
    '-name', [string]$node.name,
    '-display', 'none',
    '-monitor', 'none',
    '-serial', "file:$serialLog",
    '-drive', "file=$diskFwd,if=virtio,format=qcow2,discard=unmap",
    '-netdev', "user,id=nat0,hostfwd=tcp:127.0.0.1:$($node.ssh_port)-:22,hostfwd=tcp:127.0.0.1:$($node.docker_tls_port)-:2376",
    '-device', "virtio-net-pci,netdev=nat0,mac=$($node.nat_mac)",
    '-netdev', $privateNetdev,
    '-device', "virtio-net-pci,netdev=priv0,mac=$($node.private_mac)",
    '-smbios', $smbios
  )
  Write-Step "Starting VM $($node.name) ($($Config.qemu.accel), $($Config.qemu.memory_mb) MB, $($Config.qemu.cpus) vCPU)."
  $proc = Start-Process -FilePath $qemu -ArgumentList $argsList -WindowStyle Hidden -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog
  Set-Content -LiteralPath $pidPath -Value ([string]$proc.Id) -NoNewline -Encoding ascii
  Start-Sleep -Seconds 3
  if ($proc.HasExited) {
    $err = ''
    if (Test-Path -LiteralPath $errLog) { $err = Get-Content -Raw -LiteralPath $errLog -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $pidPath -Force -ErrorAction SilentlyContinue
    throw "QEMU exited immediately for node $NodeKey (exit $($proc.ExitCode)).`n$err"
  }
  return $proc.Id
}

function Stop-LabVm {
  param($Config, [string]$NodeKey, [switch]$Force)
  $node = Get-NodeConfig $Config $NodeKey
  $pidPath = Get-NodePidPath $NodeKey
  $existing = Read-PidFile $pidPath
  if (-not $existing -or -not (Test-LabVmProcess -NodeKey $NodeKey -ProcessId $existing)) {
    if (Test-Path -LiteralPath $pidPath) { Remove-Item -LiteralPath $pidPath -Force }
    Write-Step "Node $NodeKey is not running."
    return $false
  }
  if (-not $Force) {
    Write-Step "Requesting graceful poweroff for node $NodeKey (PID $existing)."
    [void](Invoke-Ssh -Config $Config -NodeKey $NodeKey -Command 'sudo systemctl poweroff' -AllowFailure)
    for ($i = 0; $i -lt 60; $i++) {
      if (-not (Get-Process -Id $existing -ErrorAction SilentlyContinue)) { break }
      Start-Sleep -Seconds 1
    }
  }
  $still = Get-Process -Id $existing -ErrorAction SilentlyContinue
  if ($still) {
    Write-Step "Stopping lab QEMU process $existing for node $NodeKey."
    Stop-Process -Id $existing -Force -ErrorAction Stop
    for ($i = 0; $i -lt 20; $i++) {
      if (-not (Get-Process -Id $existing -ErrorAction SilentlyContinue)) { break }
      Start-Sleep -Milliseconds 500
    }
  }
  Remove-Item -LiteralPath $pidPath -Force -ErrorAction SilentlyContinue
  return $true
}

function Wait-NodeSsh {
  param($Config, [string]$NodeKey, [int]$TimeoutSeconds = 240)
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  while ((Get-Date) -lt $deadline) {
    $r = Invoke-Ssh -Config $Config -NodeKey $NodeKey -Command 'true' -AllowFailure
    if ($r.ExitCode -eq 0) { return $true }
    Start-Sleep -Seconds 3
  }
  return $false
}

function Get-EvidenceDir {
  param([string]$Label)
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $dir = Join-Path $script:LabRoot "evidence\$stamp-$Label"
  Ensure-Directory $dir
  return $dir
}

function Add-EvidenceLine {
  param([System.Collections.Generic.List[string]]$Lines, [string]$Text)
  $Lines.Add($Text) | Out-Null
}
