<#
.SYNOPSIS
  Start a Claude Code investigation session on one SHEPARD-OSINT engagement.
.DESCRIPTION
  Points the harness's MCP server at the engagement, loads API keys saved with setx, refreshes PATH
  (so tools installed since this terminal opened are found), and starts Claude Code in the project.
  Runs in Claude Code's manual permission mode: sensitive steps (data-broker pages, searches on a
  principal's email or phone) are asked of you instead of being refused by auto mode's check.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File "C:\path\to\SHEPARD-OSINT\scripts\investigate.ps1" -Engagement D:\engagements\jdoe.db -Budget 10
  Then type /investigate in Claude Code. Works from any folder.
#>
param(
    [Parameter(Mandatory = $true)][string]$Engagement,
    [double]$Budget = 10,
    [ValidateSet("manual", "acceptEdits", "plan", "auto")][string]$PermissionMode = "manual"
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path $Engagement -PathType Leaf)) {
    Write-Host "Engagement database not found: $Engagement" -ForegroundColor Red
    Write-Host "Create one first: python -m shepard_osint --db <path\to\name.db> init --principal ""Name"" --consent <consent file>"
    exit 1
}
$Db = (Resolve-Path $Engagement).Path
$env:OSINT_ENGAGEMENT_DB = $Db
$env:OSINT_BUDGET_USD = "$Budget"

# Terminals inherit the environment of the app that opened them, so keys saved with setx and tools
# installed since (Node.js for plugin hooks, maigret, exiftool) are invisible until reloaded.
$env:Path = @([Environment]::GetEnvironmentVariable("Path", "Machine"),
              [Environment]::GetEnvironmentVariable("Path", "User"), $env:Path) -join ";"
$keys = "BRAVE_API_KEY", "HIBP_API_KEY", "PDL_API_KEY", "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN",
        "ANTHROPIC_API_KEY", "SHEPARD_OSINT_MANIFEST_KEY"
foreach ($k in $keys) {
    if (-not (Get-Item "env:$k" -ErrorAction SilentlyContinue)) {
        $v = [Environment]::GetEnvironmentVariable($k, "User")
        if ($v) { Set-Item "env:$k" $v }
    }
}
$loaded = $keys | Where-Object { Get-Item "env:$_" -ErrorAction SilentlyContinue }
$tools = "node", "maigret", "holehe", "exiftool", "bbot" | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue }
Write-Host "Engagement:  $Db"
Write-Host "Budget:      `$$Budget"
Write-Host "Keys:        $(if ($loaded) { $loaded -join ', ' } else { 'none' })"
Write-Host "Tools:       $(if ($tools) { $tools -join ', ' } else { 'none' })"
Write-Host "Permissions: $PermissionMode"
Write-Host "Type /investigate to start. Run 'python -m shepard_osint --db `"$Db`" ui' alongside to watch."

Set-Location (Split-Path $PSScriptRoot -Parent)
$cmd = Get-Command claude -ErrorAction SilentlyContinue
$exe = if ($cmd) { $cmd.Source } else { "$HOME\.local\bin\claude.exe" }
if (-not (Test-Path $exe)) { throw "Claude Code CLI not found. Install it: irm https://claude.ai/install.ps1 | iex" }
& $exe --permission-mode $PermissionMode
