param(
  [ValidateSet('A', 'B', 'All')]
  [string]$Node = 'All'
)

. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$nodes = if ($Node -eq 'All') { @('A', 'B') } else { @($Node) }
foreach ($key in $nodes) {
  [void](Start-SeedServer -Config $config -NodeKey $key)
}
foreach ($key in $nodes) {
  $pidValue = Start-LabVm -Config $config -NodeKey $key
  $nodeConfig = Get-NodeConfig $config $key
  Write-Step "Node $key ($($nodeConfig.name)) running as QEMU PID $pidValue."
}
