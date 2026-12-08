#Requires -RunAsAdministrator
#Requires -Version 5.1
param(
  [switch]$Purge
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$programDir = Join-Path $env:ProgramFiles 'TraceiraAgent'
$dataDir = Join-Path $env:ProgramData 'TraceiraAgent'

$svc = Get-Service -Name 'TraceiraAgent' -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name 'TraceiraAgent'
    }
    & sc.exe delete TraceiraAgent
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe delete failed with exit code $LASTEXITCODE"
    }
    Write-Output "removed service TraceiraAgent"
}

if (Test-Path $programDir) {
    Remove-Item -Path $programDir -Recurse -Force
    Write-Output "removed $programDir"
}

if ($Purge) {
    if (Test-Path $dataDir) {
        Remove-Item -Path $dataDir -Recurse -Force
        Write-Output "removed $dataDir"
    }
} else {
    Write-Output "kept the configuration in $dataDir (use -Purge to remove it)"
}
