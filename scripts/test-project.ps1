param(
    [switch]$System,
    [switch]$LiveModel
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    throw 'Create .venv and install the test dependencies: python -m pip install -e ".[test]"'
}
if (-not $env:GHIDRA_INSTALL_DIR) {
    throw 'Set GHIDRA_INSTALL_DIR to the Ghidra installation before running the Java tests.'
}

$runSystem = $System -or $LiveModel
$runName = 'run-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff')
$reportRoot = Join-Path $projectRoot ('tmp-test-reports\' + $runName)
New-Item -ItemType Directory -Path $reportRoot -Force | Out-Null
$unitData = Join-Path $reportRoot '.coverage'
$reportData = $unitData
$systemExit = 0
$testVariables = @('GHIDRA_AI_RUN_SYSTEM', 'GHIDRA_AI_RUN_LIVE_SYSTEM',
                   'GHIDRA_AI_SYSTEM_OUTPUT', 'GHIDRA_AI_SYSTEM_RESULTS', 'GHIDRA_AI_SYSTEM_COVERAGE')
$previousEnvironment = @{}
foreach ($name in $testVariables) {
    $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

Write-Host "Test reports: $reportRoot"
Push-Location $projectRoot
try {
    & $python -B -m coverage run "--data-file=$unitData" -m pytest tests/unit -q -p no:cacheprovider "--junitxml=$reportRoot\python-unit.xml"
    $unitExit = $LASTEXITCODE
    if ($unitExit -ne 0) { throw "Python unit tests failed. See $reportRoot\python-unit.xml" }

    Push-Location (Join-Path $projectRoot 'ghidra_extension\GhidraAI')
    try {
        if ($runSystem) { & .\gradlew.bat check buildExtension --console=plain }
        else { & .\gradlew.bat check --console=plain }
        $javaExit = $LASTEXITCODE
    }
    finally { Pop-Location }
    if ($javaExit -ne 0) { throw 'Java checks failed. See ghidra_extension/GhidraAI/build/reports/tests/test/index.html' }

    if ($runSystem) {
        $env:GHIDRA_AI_RUN_SYSTEM = '1'
        $env:GHIDRA_AI_RUN_LIVE_SYSTEM = if ($LiveModel) { '1' } else { '0' }
        $env:GHIDRA_AI_SYSTEM_RESULTS = $null
        $env:GHIDRA_AI_SYSTEM_OUTPUT = Join-Path $reportRoot 'system'
        $env:GHIDRA_AI_SYSTEM_COVERAGE = '1'
        $arguments = @('-B', '-m', 'pytest', 'tests/system', '-q', '-s', '--tb=short',
                       '-p', 'no:cacheprovider', "--junitxml=$reportRoot\system.xml")
        if (-not $LiveModel) { $arguments += @('-m', 'not model_accuracy') }
        & $python @arguments
        $systemExit = $LASTEXITCODE
        $combined = Join-Path $reportRoot 'combined'
        New-Item -ItemType Directory -Path $combined -Force | Out-Null
        $reportData = Join-Path $combined '.coverage'
        & $python -m coverage combine --keep "--data-file=$reportData" $unitData $env:GHIDRA_AI_SYSTEM_OUTPUT
        if ($LASTEXITCODE -ne 0) { throw 'Could not combine Python unit and system coverage.' }
    }

    & $python -m coverage report "--data-file=$reportData"
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate the coverage summary.' }
    & $python -m coverage html "--data-file=$reportData" -d "$reportRoot\coverage-html"
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate the coverage HTML report.' }
    & $python -m coverage xml "--data-file=$reportData" -o "$reportRoot\coverage.xml"
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate the coverage XML report.' }
    if ($systemExit -ne 0) { throw "System tests failed. See $reportRoot\system.xml" }
    Write-Host "All requested software checks passed. Reports: $reportRoot"
}
finally {
    foreach ($name in $testVariables) {
        [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name], 'Process')
    }
    Pop-Location
}
