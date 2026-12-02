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
if (-not (Test-Path -LiteralPath $Engagement -PathType Leaf)) {
    Write-Host "Engagement database not found: $Engagement" -ForegroundColor Red
    Write-Host "Create one first: python -m shepard_osint --db <path\to\name.db> init --principal ""Name"" --consent <consent file>"
    exit 1
}
if ($Budget -le 0 -or $Budget -gt 1000) { throw "Budget must be between 0 and 1000 USD" }
$Db = (Resolve-Path -LiteralPath $Engagement).Path
$env:OSINT_ENGAGEMENT_DB = $Db
$env:OSINT_BUDGET_USD = "$Budget"

# Terminals inherit the environment of the app that opened them, so tools installed since
# (Node.js for plugin hooks, maigret, exiftool) are invisible until PATH is reloaded.
$env:Path = @([Environment]::GetEnvironmentVariable("Path", "Machine"),
              [Environment]::GetEnvironmentVariable("Path", "User"), $env:Path) -join ";"

# API keys must NOT be in Claude Code's environment: every shell command the agent runs would inherit
# them. The harness's MCP server reads keys saved with setx from the user registry itself.
$keys = "BRAVE_API_KEY", "HIBP_API_KEY", "PDL_API_KEY", "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN",
        "ANTHROPIC_API_KEY", "SHEPARD_OSINT_MANIFEST_KEY"
$saved = $keys | Where-Object { [Environment]::GetEnvironmentVariable($_, "User") }
$sessionOnly = $keys | Where-Object { (Get-Item "env:$_" -ErrorAction SilentlyContinue) -and ($saved -notcontains $_) }
foreach ($k in $keys) { Remove-Item "env:$k" -ErrorAction SilentlyContinue }
if ($sessionOnly) {
    Write-Host "Not passed on (set only in this shell; save them with setx so the harness can read them): $($sessionOnly -join ', ')" -ForegroundColor Yellow
}
$loaded = $saved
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
if (-not (Test-Path -LiteralPath $exe)) { throw "Claude Code CLI not found. Install it: irm https://claude.ai/install.ps1 | iex" }
& $exe --permission-mode $PermissionMode
