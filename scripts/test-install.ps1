# Offline tests for scripts/install.ps1. Only its functions are loaded (nothing is downloaded or installed),
# so this also runs under pwsh on Linux.
$ErrorActionPreference = 'Stop'
$failed = 0

$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'install.ps1'), [ref]$null, [ref]$null)
foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}

function Check([string]$What, [bool]$Ok) {
    if ($Ok) { Write-Host "ok   $What" } else { Write-Host "FAIL $What"; $script:failed = 1 }
}

$work = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
try {
    $REPO = 'ciresnave/auth-framework'

    $CONFIG_DIR = Join-Path $work 'fresh'
    $path = Join-Path $CONFIG_DIR 'config.toml'
    Create-SampleConfig
    Check 'sample config written when none exists' (Test-Path $path -PathType Leaf)
    Check 'no temporary config left behind' (@(Get-ChildItem $CONFIG_DIR).Count -eq 1)

    Set-Content -Path $path -Value 'secret_key = "operator-value"'
    Create-SampleConfig
    Check 're-install keeps the existing config' ((Get-Content $path -Raw).Trim() -eq 'secret_key = "operator-value"')

    $CONFIG_DIR = Join-Path $work 'isdir'
    New-Item -ItemType Directory -Path (Join-Path $CONFIG_DIR 'config.toml') -Force | Out-Null
    $threw = $false
    try { Create-SampleConfig } catch { $threw = "$_" -like '*not a regular file*' }
    Check 'config path that is not a file is an error' $threw

    function Get-Service { param($Name, $ErrorAction) }
    $out = (Show-UsageInstructions 6>&1 | Out-String)
    Check 'no service commands when no service exists' (-not ($out -like '*Start-Service*'))
    function Get-Service { param($Name, $ErrorAction) 'AuthFramework' }
    $out = (Show-UsageInstructions 6>&1 | Out-String)
    Check 'service commands when the service exists' ($out -like '*Start-Service*')
}
finally {
    Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
}
exit $failed
