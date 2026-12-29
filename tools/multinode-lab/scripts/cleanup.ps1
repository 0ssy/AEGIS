param(
  [switch]$Execute
)

. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$stateRoot = Get-StateRoot
$labRoot = Get-LabRoot
$prefix = [string]$config.lab_prefix

function Write-Action {
  param([string]$Text)
  if ($Execute) { Write-Host "[cleanup] $Text" } else { Write-Host "[dry-run] $Text" }
}

Write-Host "AEGIS multinode lab cleanup (prefix '$prefix'); existing Docker Desktop/WSL resources are never targeted."
if (-not $Execute) {
  Write-Host 'Dry run only. No changes will be made. Re-run with -Execute to remove the listed lab resources.'
}

# --- Lab QEMU processes (PID + command-line prefix checked) -------------------
$vmPids = New-Object System.Collections.Generic.List[int]
foreach ($key in @('A', 'B')) {
  $pidValue = Read-PidFile (Get-NodePidPath $key)
  if ($pidValue -and (Test-LabVmProcess -NodeKey $key -ProcessId $pidValue)) {
    if (-not $vmPids.Contains($pidValue)) { $vmPids.Add($pidValue) }
  }
}
$allLabQemu = Get-CimInstance Win32_Process | Where-Object {
  $_.Name -like 'qemu-system*' -and $_.CommandLine -like "*$prefix-node-*" -and $_.CommandLine -like '*multinode-lab*'
}
foreach ($p in $allLabQemu) {
  if (-not $vmPids.Contains([int]$p.ProcessId)) { $vmPids.Add([int]$p.ProcessId) }
}
foreach ($pidValue in $vmPids) {
  Write-Action "Stop lab QEMU process PID $pidValue"
  if ($Execute) { Stop-Process -Id $pidValue -Force -ErrorAction SilentlyContinue }
}

# --- Lab seed HTTP servers (PID + command-line checks) ------------------------
$seedPids = New-Object System.Collections.Generic.List[int]
foreach ($key in @('A', 'B')) {
  $node = Get-NodeConfig $config $key
  $pidValue = Read-PidFile (Get-SeedPidPath $key)
  if ($pidValue -and (Test-SeedProcess -NodeKey $key -ProcessId $pidValue -Port $node.seed_port)) {
    if (-not $seedPids.Contains($pidValue)) { $seedPids.Add($pidValue) }
  }
}
$allSeed = @(Get-CimInstance Win32_Process | Where-Object {
  $_.Name -like 'python*' -and $_.CommandLine -like '*http.server*' -and $_.CommandLine -like '*multinode-lab*'
})
foreach ($p in $allSeed) {
  if (-not $seedPids.Contains([int]$p.ProcessId)) { $seedPids.Add([int]$p.ProcessId) }
}
foreach ($pidValue in $seedPids) {
  Write-Action "Stop lab cloud-init seed HTTP server PID $pidValue"
  if ($Execute) { Stop-Process -Id $pidValue -Force -ErrorAction SilentlyContinue }
}

# --- Lab-created Docker contexts only -----------------------------------------
$dockerMetaRoot = Join-Path $env:USERPROFILE '.docker\contexts\meta'
$dockerTlsRoot = Join-Path $env:USERPROFILE '.docker\contexts\tls'
foreach ($key in @('A', 'B')) {
  $ctx = [string]$config.contexts.$key
  $inspect = Invoke-Docker -Arguments @('context', 'inspect', $ctx) -AllowFailure
  if ($inspect.ExitCode -ne 0) {
    Write-Action "Docker context $ctx not present"
    continue
  }
  try {
    $ctxInfo = @((Invoke-Docker -Arguments @('context', 'inspect', $ctx)).Output | ConvertFrom-Json)[0]
  } catch {
    Write-Host "Refusing to remove Docker context '$ctx': could not inspect metadata."
    continue
  }
  $desc = ''
  if ($ctxInfo.Metadata -and ($ctxInfo.Metadata.PSObject.Properties.Name -contains 'Description')) {
    $desc = [string]$ctxInfo.Metadata.Description
  }
  if ($desc -notlike "*$prefix*") {
    Write-Host "Refusing to remove Docker context '$ctx': description does not identify this lab ('$desc')."
    continue
  }
  $storagePaths = @()
  if ($ctxInfo.Storage) {
    if ($ctxInfo.Storage.MetadataPath) { $storagePaths += [string]$ctxInfo.Storage.MetadataPath }
    if ($ctxInfo.Storage.TLSPath) { $storagePaths += [string]$ctxInfo.Storage.TLSPath }
  }
  Write-Action "Remove lab Docker context $ctx (description: $desc)"
  if ($Execute) {
    [void](Invoke-Docker -Arguments @('context', 'rm', $ctx))
    $allowedRoot = (Join-Path $env:USERPROFILE '.docker\contexts') + '\'
    foreach ($storagePath in $storagePaths) {
      if (-not $storagePath) { continue }
      $full = [System.IO.Path]::GetFullPath($storagePath)
      if (-not $full.StartsWith($allowedRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        Write-Host "Refusing to remove unexpected Docker context storage path: $full"
        continue
      }
      if (Test-Path -LiteralPath $full) { Remove-Item -LiteralPath $full -Recurse -Force }
    }
  }
}

# --- Lab state directory (disposable disks, cloud-init, keys, logs) -----------
if (Test-Path -LiteralPath $stateRoot) {
  $resolved = (Resolve-Path -LiteralPath $stateRoot).Path
  $expected = (Join-Path $labRoot '.state')
  if ($resolved -ne $expected) {
    Write-Host "Refusing to remove unexpected state path: $resolved"
  } else {
    Write-Action "Remove lab state directory $resolved (disposable VM disks, generated keys/certs, cloud-init, logs)"
    if ($Execute) { Remove-Item -LiteralPath $resolved -Recurse -Force }
  }
} else {
  Write-Action 'Lab state directory not present'
}

# --- Prefix-scoped temp probe files only --------------------------------------
$tempFiles = @(Get-ChildItem -LiteralPath $env:TEMP -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$prefix-*" })
foreach ($f in $tempFiles) {
  Write-Action "Remove lab temp file $($f.FullName)"
  if ($Execute) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue }
}

if ($Execute) {
  Write-Host 'Cleanup complete. Evidence under tools/multinode-lab/evidence was preserved.'
} else {
  Write-Host 'Dry run complete. No changes were made.'
}
