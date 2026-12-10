[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("up", "start", "down", "stop", "status", "ps")]
    [string]$Action = "up",

    [ValidateSet("all", "none", "juice-shop", "crapi", "dvwa", "webgoat", "pygoat")]
    [string]$Target = "all",

    [Parameter(Position = 1)]
    [string]$CrapiDir = ""
)

$ErrorActionPreference = "Stop"

$PanelScript = Join-Path $PSScriptRoot "panel\start.ps1"
if (-not (Test-Path $PanelScript)) {
    throw "Nie znaleziono skryptu '$PanelScript'."
}

if ([string]::IsNullOrWhiteSpace($CrapiDir)) {
    & $PanelScript -Action $Action -Target $Target
} else {
    & $PanelScript -Action $Action -Target $Target -CrapiDir $CrapiDir
}
exit $LASTEXITCODE
