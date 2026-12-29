param(
  [switch]$SkipImageDownload
)

. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$labRoot = Get-LabRoot
$stateRoot = Get-StateRoot
$startedAt = Get-Date

Write-Step 'Provisioning AEGIS multinode lab (QEMU + mutual-TLS Docker contexts).'

# --- Preflight conflict checks -------------------------------------------------
foreach ($key in @('A', 'B')) {
  $ctx = $config.contexts.$key
  $existing = Invoke-Docker -Arguments @('context', 'inspect', $ctx) -AllowFailure
  if ($existing.ExitCode -eq 0) {
    throw "Docker context '$ctx' already exists. Refusing to replace it."
  }
}
$labVmProcesses = @(Get-CimInstance Win32_Process | Where-Object {
  $_.Name -like 'qemu-system*' -and $_.CommandLine -like '*aegis-multinode-lab*'
})
if ($labVmProcesses.Count -gt 0) {
  throw 'A lab QEMU process is already running. Run stop.ps1 or cleanup.ps1 first.'
}
if (Test-Path -LiteralPath $stateRoot) {
  $children = @(Get-ChildItem -LiteralPath $stateRoot -Force -ErrorAction SilentlyContinue)
  if ($children.Count -gt 0) {
    throw "Lab state already exists at $stateRoot. Use start.ps1/resume or cleanup.ps1 -Execute."
  }
}
$usedPorts = @(22021, 22022, 23761, 23762, 28021, 28022, 28031, 28032,
  [int]$config.nodes.A.ssh_port, [int]$config.nodes.A.docker_tls_port, [int]$config.nodes.A.seed_port,
  [int]$config.nodes.B.ssh_port, [int]$config.nodes.B.docker_tls_port, [int]$config.nodes.B.seed_port,
  [int]$config.private_network.udp_ports.A, [int]$config.private_network.udp_ports.B) | Sort-Object -Unique
foreach ($port in $usedPorts) {
  $listener = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue
  if ($listener) { throw "TCP port $port is already in use by another process." }
  $udp = Get-NetUDPEndpoint -LocalPort $port -ErrorAction SilentlyContinue
  if ($udp) { throw "UDP port $port is already in use by another process." }
}
foreach ($path in @($config.qemu.executable, $config.qemu.qemu_img)) {
  if (-not (Test-Path -LiteralPath $path)) { throw "Required QEMU binary not found: $path" }
}
foreach ($cmd in @('python.exe', 'docker.exe')) {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "Required command not found: $cmd" }
}

# Dry WHPX probe: no VM disk or persistent state is created.
$probeOut = Join-Path $env:TEMP 'aegis-multinode-lab-whpx-probe.out'
$probeErr = Join-Path $env:TEMP 'aegis-multinode-lab-whpx-probe.err'
Remove-Item -LiteralPath $probeOut, $probeErr -Force -ErrorAction SilentlyContinue
if ($config.qemu.accel -eq 'whpx') {
  $probe = Start-Process -FilePath $config.qemu.executable -ArgumentList @('-accel', 'whpx', '-machine', 'q35', '-m', '64', '-display', 'none', '-nodefaults', '-S') -WindowStyle Hidden -PassThru -RedirectStandardOutput $probeOut -RedirectStandardError $probeErr
  Start-Sleep -Seconds 2
  if ($probe.HasExited) {
    $msg = Get-Content -Raw -LiteralPath $probeErr -ErrorAction SilentlyContinue
    throw "WHPX acceleration is not usable by QEMU: $msg"
  }
  Stop-Process -Id $probe.Id -Force
  Write-Step 'WHPX acceleration probe succeeded.'
}

# --- State directories, SSH keys, TLS material --------------------------------
foreach ($dir in @(
    $stateRoot,
    (Join-Path $stateRoot 'images'),
    (Join-Path $stateRoot 'vm'),
    (Join-Path $stateRoot 'ssh'),
    (Join-Path $stateRoot 'certs'),
    (Join-Path $stateRoot 'cloud-init'),
    (Join-Path $stateRoot 'pids'),
    (Join-Path $stateRoot 'logs')
  )) {
  Ensure-Directory $dir
}
Set-Content -LiteralPath (Join-Path $stateRoot 'provisioning-started') -Value ([string](Get-Date -Format o)) -Encoding ascii

$sshKeygen = Get-SshKeygenPath
foreach ($key in @('A', 'B')) {
  $node = Get-NodeConfig $config $key
  $keyPath = Get-NodeSshKey $key
  [void](Invoke-Native -FilePath $sshKeygen -Arguments @('-t', 'ed25519', '-f', $keyPath, '-N', '', '-C', "aegis-multinode-lab-node-$($key.ToLowerInvariant())"))
  Ensure-Directory (Get-NodeSeedDir $key)
  $pub = (Get-Content -Raw -LiteralPath "$keyPath.pub").Trim()
  $template = Get-Content -Raw -LiteralPath (Join-Path $labRoot 'cloud-init\user-data.tmpl')
  $userData = $template.Replace('@@HOSTNAME@@', [string]$node.hostname).Replace('@@SSH_PUBKEY@@', $pub)
  Set-Content -LiteralPath (Join-Path (Get-NodeSeedDir $key) 'user-data') -Value $userData -Encoding utf8NoBOM
  Set-Content -LiteralPath (Join-Path (Get-NodeSeedDir $key) 'meta-data') -Value "instance-id: $($node.name)`nlocal-hostname: $($node.hostname)`n" -Encoding utf8NoBOM
}
Set-Content -LiteralPath (Join-Path $stateRoot 'ssh\known_hosts') -Value '' -Encoding ascii

$python = (Get-Command python.exe -ErrorAction Stop).Source
$tlsGen = Join-Path $PSScriptRoot 'gen-tls.py'
$nodeArgs = @()
foreach ($key in @('A', 'B')) {
  $node = Get-NodeConfig $config $key
  $nodeArgs += @('--node', "$key`:$($node.private_ip)")
}
[void](Invoke-Native -FilePath $python -Arguments (@($tlsGen, '--out', (Join-Path $stateRoot 'certs')) + $nodeArgs))
Write-Step 'Generated lab TLS material under .state/certs (gitignored).'

# --- Base image download + checksum verification -------------------------------
$imgName = [string]$config.base_image.filename
$imgPath = Join-Path $stateRoot "images\$imgName"
$sumsPath = Join-Path $stateRoot 'images\SHA256SUMS'
if ($SkipImageDownload -and (Test-Path -LiteralPath $imgPath) -and (Test-Path -LiteralPath $sumsPath)) {
  Write-Step 'Skipping image download; verifying existing cached base image.'
} else {
  if (Test-Path -LiteralPath $imgPath) { Remove-Item -LiteralPath $imgPath -Force }
  if (Test-Path -LiteralPath $sumsPath) { Remove-Item -LiteralPath $sumsPath -Force }
  Write-Step "Downloading Ubuntu cloud image (~608 MB) and SHA256SUMS."
  $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
  if (-not (Test-Path -LiteralPath $curl)) { throw "curl.exe not found at $curl" }
  [void](Invoke-Native -FilePath $curl -Arguments @('-fL', '--retry', '3', '--connect-timeout', '30', '-o', $sumsPath, [string]$config.base_image.sha256sums_url))
  [void](Invoke-Native -FilePath $curl -Arguments @('-fL', '--retry', '3', '--connect-timeout', '30', '--retry-delay', '3', '-o', $imgPath, [string]$config.base_image.url))
}
$sumLine = Select-String -LiteralPath $sumsPath -Pattern ("^([0-9a-fA-F]{64})\s+\*?" + [regex]::Escape($imgName) + "$") | Select-Object -First 1
if (-not $sumLine) { throw "Could not find $imgName in SHA256SUMS." }
$expectedHash = $sumLine.Matches[0].Groups[1].Value.ToLowerInvariant()
$actualHash = (Get-FileHash -LiteralPath $imgPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -ne $expectedHash) {
  throw "Base image SHA256 mismatch: expected $expectedHash, got $actualHash"
}
Write-Step "Base image SHA256 verified: $actualHash"

# --- Disposable VM overlays ----------------------------------------------------
$qemuImg = [string]$config.qemu.qemu_img
foreach ($key in @('A', 'B')) {
  $disk = Get-NodeVMDisk $key
  [void](Invoke-Native -FilePath $qemuImg -Arguments @('create', '-f', 'qcow2', '-b', $imgPath, '-F', 'qcow2', $disk, [string]$config.qemu.disk_size))
}
Write-Step 'Created disposable qcow2 overlays for nodes A and B.'

# --- Start seed HTTP servers and VMs ------------------------------------------
foreach ($key in @('A', 'B')) {
  [void](Start-SeedServer -Config $config -NodeKey $key)
}
foreach ($key in @('A', 'B')) {
  [void](Start-LabVm -Config $config -NodeKey $key)
}
Write-Step 'VMs started; waiting for SSH and cloud-init.'

foreach ($key in @('A', 'B')) {
  $node = Get-NodeConfig $config $key
  if (-not (Wait-NodeSsh -Config $config -NodeKey $key -TimeoutSeconds 300)) {
    throw "Timed out waiting for SSH on node $key ($($node.hostname))."
  }
  Write-Step "Node $key SSH is up; waiting for cloud-init."
  $ci = Invoke-Ssh -Config $config -NodeKey $key -Command 'cloud-init status --wait' -AllowFailure
  if ($ci.ExitCode -ne 0) {
    throw "cloud-init failed on node $key (exit $($ci.ExitCode)): $($ci.Output)"
  }
  Write-Step "Cloud-init finished on node $key."
}

# --- Configure Docker, networking, and guest firewall --------------------------
$prepareLocal = Join-Path $PSScriptRoot 'guest\prepare-node.sh'
foreach ($key in @('A', 'B')) {
  $node = Get-NodeConfig $config $key
  Write-Step "Configuring Docker Engine, private NIC, TLS, and firewall on node $key."
  [void](Invoke-Ssh -Config $config -NodeKey $key -Command 'mkdir -p /tmp/aegis-multinode-lab-tls && chmod 700 /tmp/aegis-multinode-lab-tls')
  $certs = Get-NodeCertDir $key
  [void](Copy-ToGuest -Config $config -NodeKey $key -LocalPath (Join-Path $stateRoot 'certs\ca.crt') -RemotePath '/tmp/aegis-multinode-lab-tls/ca.crt')
  [void](Copy-ToGuest -Config $config -NodeKey $key -LocalPath (Join-Path $certs 'server.crt') -RemotePath '/tmp/aegis-multinode-lab-tls/server.crt')
  [void](Copy-ToGuest -Config $config -NodeKey $key -LocalPath (Join-Path $certs 'server.key') -RemotePath '/tmp/aegis-multinode-lab-tls/server.key')
  [void](Copy-ToGuest -Config $config -NodeKey $key -LocalPath $prepareLocal -RemotePath '/tmp/aegis-multinode-lab-prepare-node.sh')
  $remote = "sudo bash /tmp/aegis-multinode-lab-prepare-node.sh '$($node.hostname)' '$($node.private_cidr)' '$($node.private_mac)' '$($node.data_root)' '$($config.swarm.subnet)' /tmp/aegis-multinode-lab-tls"
  $result = Invoke-Ssh -Config $config -NodeKey $key -Command $remote -AllowFailure
  $logPath = Join-Path $stateRoot "logs\prepare-node-$($key.ToLowerInvariant()).log"
  Set-Content -LiteralPath $logPath -Value $result.Output -Encoding utf8NoBOM
  if ($result.ExitCode -ne 0) {
    throw "Node $key preparation failed (exit $($result.ExitCode)); see $logPath`n$($result.Output)"
  }
  Write-Step "Node $key preparation succeeded."
}

# --- Create Docker contexts (mutual TLS, loopback-only endpoints) --------------
foreach ($key in @('A', 'B')) {
  $node = Get-NodeConfig $config $key
  $ctx = [string]$config.contexts.$key
  $certs = Get-NodeCertDir $key
  $ca = (Join-Path $stateRoot 'certs\ca.crt') -replace '\\', '/'
  $cert = (Join-Path $certs 'client.crt') -replace '\\', '/'
  $clientKey = (Join-Path $certs 'client.key') -replace '\\', '/'
  $endpointHost = "tcp://127.0.0.1:$($node.docker_tls_port)"
  [void](Invoke-Docker -Arguments @('context', 'create', $ctx, '--description', "AEGIS multinode lab node $key (aegis-multinode-lab)", '--docker', "host=$endpointHost,ca=$ca,cert=$cert,key=$clientKey"))
  $ver = Invoke-Docker -Arguments @('--context', $ctx, 'version', '--format', '{{.Server.Version}}') -AllowFailure
  if ($ver.ExitCode -ne 0) {
    throw "Docker context $ctx is not usable over TLS: $($ver.Output)"
  }
  Write-Step "Context $ctx connected to Docker Engine $($ver.Output.Trim()) on node $key."
}

# --- Swarm initialization over the private 10.10.0.0/24 link ------------------
$ctxA = [string]$config.contexts.A
$ctxB = [string]$config.contexts.B
$ipA = [string]$config.nodes.A.private_ip
$ipB = [string]$config.nodes.B.private_ip
$swarmInit = Invoke-Docker -Arguments @('--context', $ctxA, 'swarm', 'init', '--advertise-addr', $ipA, '--listen-addr', "${ipA}:2377", '--data-path-addr', $ipA) -AllowFailure
if ($swarmInit.ExitCode -ne 0) { throw "Swarm init failed on node A: $($swarmInit.Output)" }
$tokenResult = Invoke-Docker -Arguments @('--context', $ctxA, 'swarm', 'join-token', '-q', 'worker')
$workerToken = $tokenResult.Output.Trim()
if (-not $workerToken) { throw 'Swarm worker join token was empty.' }
$dockerExe = (Get-Command docker.exe -ErrorAction Stop).Source
$oldEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$joinLines = & $dockerExe --context $ctxB swarm join --token $workerToken --advertise-addr $ipB --listen-addr "${ipB}:2377" --data-path-addr $ipB "${ipA}:2377" 2>&1 | ForEach-Object { $_.ToString() }
$joinCode = $LASTEXITCODE
$ErrorActionPreference = $oldEap
$workerToken = $null
if ($joinCode -ne 0) {
  throw "Swarm join failed on node B (exit $joinCode): $($joinLines -join ' ')"
}
Write-Step 'Swarm initialized on node A and joined by node B over the private link.'

$swarmReady = $false
for ($i = 0; $i -lt 60; $i++) {
  $nodes = Invoke-Docker -Arguments @('--context', $ctxA, 'node', 'ls', '--format', '{{.Hostname}}|{{.Status}}|{{.Availability}}|{{.ManagerStatus}}') -AllowFailure
  if ($nodes.ExitCode -eq 0) {
    $lines = @($nodes.Output -split "`n" | Where-Object { $_.Trim() })
    $aReady = $lines | Where-Object { $_ -like "$($config.nodes.A.hostname)|Ready|Active|Leader" }
    $bReady = $lines | Where-Object { $_ -like "$($config.nodes.B.hostname)|Ready|Active|" }
    if ($aReady -and $bReady) { $swarmReady = $true; break }
  }
  Start-Sleep -Seconds 2
}
if (-not $swarmReady) { throw 'Timed out waiting for both Swarm nodes to become Ready.' }
Write-Step 'Both Swarm nodes are Ready; promoting node B to a second manager.'

# Docker Swarm only materializes manager-created attachable overlays on a worker
# after a task is scheduled there. Promoting B makes Swarm network state visible
# through both independent Docker contexts so per-node API/overlay checks work.
$promote = Invoke-Docker -Arguments @('--context', $ctxA, 'node', 'promote', [string]$config.nodes.B.hostname) -AllowFailure
if ($promote.ExitCode -ne 0) {
  throw "Promoting node B to Swarm manager failed: $($promote.Output)"
}
$managersReady = $false
for ($i = 0; $i -lt 60; $i++) {
  $nodes = Invoke-Docker -Arguments @('--context', $ctxA, 'node', 'ls', '--format', '{{.Hostname}}|{{.Status}}|{{.Availability}}|{{.ManagerStatus}}') -AllowFailure
  if ($nodes.ExitCode -eq 0) {
    $lines = @($nodes.Output -split "`n" | Where-Object { $_.Trim() })
    $aLeader = $lines | Where-Object { $_ -like "$($config.nodes.A.hostname)|Ready|Active|Leader" }
    $bManager = $lines | Where-Object { $_ -like "$($config.nodes.B.hostname)|Ready|Active|Reachable" }
    if ($aLeader -and $bManager) { $managersReady = $true; break }
  }
  Start-Sleep -Seconds 2
}
if (-not $managersReady) { throw 'Timed out waiting for node A (Leader) and node B (Reachable manager).' }
Write-Step 'Both Swarm managers are Ready; node A is Leader and node B is Reachable.'

# --- Preload images on both independent nodes ---------------------------------
$imageDigests = @()
foreach ($key in @('A', 'B')) {
  $ctx = [string]$config.contexts.$key
  foreach ($image in @($config.images)) {
    Write-Step "Pulling $image on node $key."
    $pull = Invoke-Docker -Arguments @('--context', $ctx, 'pull', [string]$image) -AllowFailure
    if ($pull.ExitCode -ne 0) { throw "Pulling $image on node $key failed: $($pull.Output)" }
    $digest = (Invoke-Docker -Arguments @('--context', $ctx, 'image', 'inspect', '--format', '{{index .RepoDigests 0}}', [string]$image)).Output.Trim()
    $imageDigests += "node=$key image=$image digest=$digest"
  }
}

# --- Final secret-free provisioning evidence -----------------------------------
$evidenceDir = Get-EvidenceDir -Label 'provision'
$summary = New-Object System.Collections.Generic.List[string]
Add-EvidenceLine $summary "AEGIS multinode lab provisioning summary"
Add-EvidenceLine $summary "timestamp_utc=$(Get-Date -Format o)"
Add-EvidenceLine $summary "base_image_sha256=$actualHash"
Add-EvidenceLine $summary "qemu_accel=$($config.qemu.accel) cpus=$($config.qemu.cpus) memory_mb=$($config.qemu.memory_mb) disk_size=$($config.qemu.disk_size)"
Add-EvidenceLine $summary "lab_prefix=$($config.lab_prefix)"
foreach ($key in @('A', 'B')) {
  $node = Get-NodeConfig $config $key
  $ctx = [string]$config.contexts.$key
  $info = (Invoke-Docker -Arguments @('--context', $ctx, 'info', '--format', 'daemon_id={{.ID}} name={{.Name}} root={{.DockerRootDir}} swarm={{.Swarm.LocalNodeState}} server={{.ServerVersion}}')).Output.Trim()
  $endpoint = (Invoke-Docker -Arguments @('--context', $ctx, 'context', 'inspect', $ctx, '--format', '{{(index .Endpoints "docker").Host}}')).Output.Trim()
  Add-EvidenceLine $summary "node_$key hostname=$($node.hostname) private_ip=$($node.private_ip) data_root=$($node.data_root)"
  Add-EvidenceLine $summary "node_$key context=$ctx endpoint=$endpoint"
  Add-EvidenceLine $summary "node_$key docker_info: $info"
}
$nodesOut = (Invoke-Docker -Arguments @('--context', $ctxA, 'node', 'ls', '--format', '{{.ID}}|{{.Hostname}}|{{.Status}}|{{.Availability}}|{{.ManagerStatus}}|{{.EngineVersion}}')).Output
Add-EvidenceLine $summary "swarm_nodes:"
foreach ($line in @($nodesOut -split "`n" | Where-Object { $_.Trim() })) { Add-EvidenceLine $summary "  $line" }
foreach ($line in $imageDigests) { Add-EvidenceLine $summary $line }
$summaryPath = Join-Path $evidenceDir 'provision-summary.txt'
Set-Content -LiteralPath $summaryPath -Value ($summary -join "`n") -Encoding utf8NoBOM

$marker = [pscustomobject]@{
  provisioned_at = (Get-Date -Format o)
  base_image_sha256 = $actualHash
  evidence_dir = $evidenceDir
  contexts = $config.contexts
  nodes = $config.nodes
}
$marker | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $stateRoot 'provisioned') -Encoding utf8NoBOM
Write-Step "Provisioning complete. Evidence: $summaryPath"
Get-Content -LiteralPath $summaryPath
