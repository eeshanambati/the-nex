#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    # Also delete C:\ProgramData\TheNex (logs, model, settings and every quarantined file).
    [switch]$Purge
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$InstallDir = Join-Path $env:ProgramData 'TheNex'
$ServiceName = 'TheNex'
$Exe = Join-Path $InstallDir 'the-nex.exe'
$MachineRunKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$UserRunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$TaskName = 'TheNex Notifier'
$Sc = Join-Path $env:SystemRoot 'System32\sc.exe'

function Invoke-Native {
    param([string]$FilePath, [string[]]$Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $FilePath @Arguments | Out-Host
        return $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
}

function Remove-RunValue {
    param([string]$Key, [string]$Name)
    if (Get-ItemProperty -Path $Key -Name $Name -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -Path $Key -Name $Name
        Write-Host "Removed $Key\$Name"
    }
}

if (Test-Path -LiteralPath $Exe) {
    $code = Invoke-Native $Exe @('--uninstall')
    if ($code -ne 0) { Write-Warning "the-nex.exe --uninstall exited with $code; falling back to sc.exe." }
}
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Invoke-Native $Sc @('stop', $ServiceName) | Out-Null
    Start-Sleep -Seconds 2
    Invoke-Native $Sc @('delete', $ServiceName) | Out-Null
}

Remove-RunValue -Key $MachineRunKey -Name 'TheNexNotifier'
Remove-RunValue -Key $UserRunKey -Name 'TheNexTray'
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($task) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed scheduled task '$TaskName'"
}

Get-Process -Name 'the-nex', 'the-nex-gui' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

if ($Purge) {
    if (Test-Path -LiteralPath $InstallDir) {
        # Quarantined files are someone's files: -Purge deletes everything else and keeps them.
        $Kept = Join-Path $InstallDir 'Quarantine'
        if ((Test-Path -LiteralPath $Kept) -and (Get-ChildItem -LiteralPath $Kept -Force | Select-Object -First 1)) {
            Get-ChildItem -LiteralPath $InstallDir -Force |
                Where-Object { $_.FullName -ne $Kept } |
                Remove-Item -Recurse -Force
            Write-Host "Deleted $InstallDir except $Kept : the files The Nex set aside are kept."
            Write-Host 'Delete that folder yourself once you no longer need them.'
        }
        else {
            Remove-Item -LiteralPath $InstallDir -Recurse -Force
            Write-Host "Deleted $InstallDir"
        }
    }
}
else {
    Write-Host "Kept $InstallDir (quarantine, logs, settings, model). Re-run with -Purge to delete it."
}
Write-Host 'The Nex has been uninstalled.'
