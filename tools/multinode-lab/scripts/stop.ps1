param(
  [ValidateSet('A', 'B', 'All')]
  [string]$Node = 'All',
  [switch]$Force
)

. (Join-Path $PSScriptRoot 'common.ps1')

$config = Get-LabConfig
$nodes = if ($Node -eq 'All') { @('B', 'A') } else { @($Node) }
foreach ($key in $nodes) {
  [void](Stop-LabVm -Config $config -NodeKey $key -Force:$Force)
  Stop-SeedServer -Config $config -NodeKey $key
}
