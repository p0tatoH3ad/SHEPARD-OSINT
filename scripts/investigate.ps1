<#
.SYNOPSIS
  Kept for compatibility: `shepard start <engagement>` does this now (live UI + Claude Code, ready for
  /investigate). Takes an engagement name (jdoe) or the path to its .db file.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\investigate.ps1 -Engagement jdoe -Budget 10
#>
param(
    [Parameter(Mandatory = $true)][string]$Engagement,
    [double]$Budget = 10,
    [ValidateSet("manual", "acceptEdits", "plan", "auto")][string]$PermissionMode = "manual"
)
$ErrorActionPreference = "Stop"
$shepard = Get-Command shepard -ErrorAction SilentlyContinue
if ($shepard) {
    & $shepard.Source start $Engagement --budget $Budget --permission-mode $PermissionMode
} else {
    $env:PYTHONPATH = Split-Path $PSScriptRoot -Parent
    & python -m shepard_osint start $Engagement --budget $Budget --permission-mode $PermissionMode
}
exit $LASTEXITCODE
