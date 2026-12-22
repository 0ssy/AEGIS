[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$RepoRoot,
    [Parameter(Mandatory = $true)][string]$PythonExecutable,
    [Parameter(Mandatory = $true)][string]$PkiDirectory,
    [Parameter(Mandatory = $true)][string]$BackupDirectory,
    [Parameter(Mandatory = $true)][string]$CaPassphraseFile,
    [Parameter(Mandatory = $true)][string]$BackupPassphraseFile,
    [string]$EnrollmentDatabasePath,
    [string]$TaskName = "AEGIS-PKI-Backup",
    [string]$DailyAt = "02:15",
    [int]$RetentionCount = 30,
    [string]$SftpHost,
    [string]$SftpUser,
    [string]$SftpDirectory,
    [string]$SshIdentityFile,
    [string]$KnownHostsFile,
    [int]$SftpPort = 22
)

$ErrorActionPreference = "Stop"

function Quote-Argument([string]$Value) {
    $escaped = $Value.Replace('\', '\\').Replace('"', '\"')
    return '"' + $escaped + '"'
}

foreach ($requiredPath in @($RepoRoot, $PythonExecutable, $PkiDirectory, $CaPassphraseFile, $BackupPassphraseFile)) {
    if (-not (Test-Path -LiteralPath $requiredPath)) {
        throw "Required path does not exist: $requiredPath"
    }
}
if ($CaPassphraseFile -eq $BackupPassphraseFile) {
    throw "CA and backup passphrases must be stored in separate files."
}
if (-not (Test-Path -LiteralPath $BackupDirectory)) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
}

# Restrict unattended task secrets to the task identity and SYSTEM. Keep the
# CA and backup passphrases in separate files and do not place them in the CA
# directory or backup directory.
$taskIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
if ($EnrollmentDatabasePath) {
    if (-not (Test-Path -LiteralPath $EnrollmentDatabasePath -PathType Leaf)) {
        throw "Enrollment database must be an existing file: $EnrollmentDatabasePath"
    }
    & icacls $EnrollmentDatabasePath /inheritance:r /grant:r "$($taskIdentity):(R)" "SYSTEM:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict ACL on enrollment database." }
    $enrollmentDirectory = Split-Path -Parent $EnrollmentDatabasePath
    & icacls $enrollmentDirectory /inheritance:r /grant:r "$($taskIdentity):(OI)(CI)(M)" "SYSTEM:(OI)(CI)(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict ACL on enrollment database directory." }
}
foreach ($secretPath in @($CaPassphraseFile, $BackupPassphraseFile)) {
    & icacls $secretPath /inheritance:r /grant:r "$($taskIdentity):(R)" "SYSTEM:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict ACL on secret file: $secretPath" }
}
& icacls $BackupDirectory /inheritance:r /grant:r "$($taskIdentity):(OI)(CI)(M)" "SYSTEM:(OI)(CI)(F)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict ACL on backup directory." }

$arguments = @(
    "-m", "control_plane.pki_backup_cli", "backup-once",
    "--pki-dir", $PkiDirectory,
    "--backup-dir", $BackupDirectory,
    "--ca-passphrase-file", $CaPassphraseFile,
    "--backup-passphrase-file", $BackupPassphraseFile,
    "--retention-count", "$RetentionCount"
)
if ($EnrollmentDatabasePath) {
    $arguments += @("--enrollment-db", $EnrollmentDatabasePath)
}
$sftpValues = @($SftpHost, $SftpUser, $SftpDirectory, $SshIdentityFile, $KnownHostsFile)
if ($sftpValues | Where-Object { $_ }) {
    if ($sftpValues | Where-Object { -not $_ }) {
        throw "SFTP replication requires host, user, directory, SSH identity, and known_hosts."
    }
    foreach ($sshFile in @($SshIdentityFile, $KnownHostsFile)) {
        if (-not (Test-Path -LiteralPath $sshFile -PathType Leaf)) {
            throw "SFTP SSH identity and known_hosts must be existing files: $sshFile"
        }
        & icacls $sshFile /inheritance:r /grant:r "$($taskIdentity):(R)" "SYSTEM:(F)" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not restrict ACL on SFTP file: $sshFile" }
    }
    foreach ($pair in @(
        @("--sftp-host", $SftpHost),
        @("--sftp-user", $SftpUser),
        @("--sftp-dir", $SftpDirectory),
        @("--sftp-identity-file", $SshIdentityFile),
        @("--sftp-known-hosts-file", $KnownHostsFile),
        @("--sftp-port", "$SftpPort")
    )) {
        $arguments += $pair
    }
}
$argumentLine = ($arguments | ForEach-Object { Quote-Argument $_ }) -join " "
$action = New-ScheduledTaskAction -Execute $PythonExecutable -Argument $argumentLine -WorkingDirectory $RepoRoot
$trigger = New-ScheduledTaskTrigger -Daily -At ([datetime]::ParseExact($DailyAt, "HH:mm", $null))
$principal = New-ScheduledTaskPrincipal -UserId $taskIdentity -LogonType S4U -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Write-Output "Registered daily task '$TaskName' at $DailyAt. Review its last-run result in Task Scheduler."
