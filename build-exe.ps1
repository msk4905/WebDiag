param(
    [string]$Python = 'python',
    [string]$TestUrl = 'https://www.microsoft.com/',
    [string]$BuiltExe
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code $LASTEXITCODE ($Program $($Arguments[0]))."
    }
}

function Read-JsonFile {
    param([string]$Path)
    Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}

$root = $PSScriptRoot
$build = Join-Path $root 'build'
$id = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$work = Join-Path $build $id
$smoke = Join-Path $work 'smoke'
$sourceVersionLine = $null
$versionPattern = '^WebDiag (\d+\.\d+(?:\.\d+)?)$'
if ($BuiltExe) {
    if (-not (Test-Path -LiteralPath $BuiltExe -PathType Leaf)) { throw 'The supplied EXE does not exist.' }
    $stagedExe = (Resolve-Path -LiteralPath $BuiltExe).Path
} else {
    $venv = Join-Path $build 'packaging-venv'
    $buildPython = Join-Path $venv 'Scripts\python.exe'
    $source = Join-Path $root 'webdiag.py'
    Invoke-Checked -Program $Python -Arguments @('-B', (Join-Path $root 'verify.py'))
    $sourceVersionLine = & $Python -B $source --version
    if ($LASTEXITCODE -ne 0 -or $sourceVersionLine -cnotmatch $versionPattern) {
        throw 'Could not determine the source CLI version.'
    }
    if (-not (Test-Path -LiteralPath $buildPython -PathType Leaf)) {
        Invoke-Checked -Program $Python -Arguments @('-B', '-m', 'venv', $venv)
    }
    Invoke-Checked -Program $buildPython -Arguments @('-B', '-m', 'pip', '--disable-pip-version-check', 'install',
        '--only-binary=:all:', '--no-input', '--retries', '1', '--timeout', '15', 'PyInstaller==6.22.3')
    $staging = Join-Path $work 'dist'
    New-Item -ItemType Directory -Path $work | Out-Null
    $buildPath = $env:PATH
    $buildModulePath = $env:PYTHONPATH
    $buildPythonHome = $env:PYTHONHOME
    Push-Location -LiteralPath $root
    try {
        $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
        $env:PYTHONPATH = $null
        $env:PYTHONHOME = $null
        Invoke-Checked -Program $buildPython -Arguments @('-B', '-m', 'PyInstaller', '--noconfirm', '--onefile', '--console', '--noupx',
            '--name', 'WebDiag', '--specpath', $work, '--workpath', (Join-Path $work 'work'), '--distpath', $staging, $source)
    } finally {
        Pop-Location
        $env:PATH = $buildPath
        $env:PYTHONPATH = $buildModulePath
        $env:PYTHONHOME = $buildPythonHome
    }
    $stagedExe = Join-Path $staging 'WebDiag.exe'
}

New-Item -ItemType Directory -Path $smoke -Force | Out-Null
$exe = Join-Path $smoke 'WebDiag.exe'
Copy-Item -LiteralPath $stagedExe -Destination $exe
$previousPath = $env:PATH
$previousPythonPath = $env:PYTHONPATH
$previousPythonHome = $env:PYTHONHOME
Push-Location -LiteralPath $smoke
try {
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
    $env:PYTHONPATH = $null
    $env:PYTHONHOME = $null

    $exeVersion = & $exe --version
    if ($LASTEXITCODE -ne 0 -or $exeVersion -cnotmatch $versionPattern) { throw 'Could not determine the EXE version.' }
    $version = $Matches[1]
    if ($sourceVersionLine -and $exeVersion -cne $sourceVersionLine) { throw 'Built EXE version mismatch.' }
    Invoke-Checked -Program $exe -Arguments @('--help')
    Invoke-Checked -Program $exe -Arguments @('check', $TestUrl, '--label', 'EXE baseline', '--context', '--save', 'baseline.json')
    $baseline = Read-JsonFile 'baseline.json'
    if ($baseline.tls.status -ne 'verified' -or $baseline.http.status -ne 'response' -or
        $baseline.context.status -ne 'collected' -or $baseline.http.status_code -notin (200..399)) {
        throw 'EXE baseline did not complete a healthy HTTPS check and context collection.'
    }
    $peer = @($baseline.tcp.attempts | Where-Object status -eq 'connected')[0].peer_ip

    Invoke-Checked -Program $exe -Arguments @('check', $TestUrl, '--label', 'EXE current', '--connect-ip', $peer, '--save', 'current.json')
    $current = Read-JsonFile 'current.json'
    if ($current.tls.status -ne 'verified' -or $current.http.status_code -notin (200..399)) {
        throw 'EXE pinned HTTPS check did not return a healthy response.'
    }
    Invoke-Checked -Program $exe -Arguments @('compare', 'baseline.json', 'current.json', '--report', 'handoff.txt', '--bundle', 'handoff.zip')
    Expand-Archive -LiteralPath 'handoff.zip' -DestinationPath 'handoff-expanded'
    $bundle = Read-JsonFile 'handoff-expanded\summary.json'
    $reportText = (Get-Content -LiteralPath 'handoff.txt' -Raw -Encoding UTF8).Replace("`r`n", "`n")
    $bundleText = (Get-Content -LiteralPath 'handoff-expanded\handoff.txt' -Raw -Encoding UTF8).Replace("`r`n", "`n")
    if ($reportText -cne $bundleText -or
        $bundle.current.http_status -ne $current.http.status_code) { throw 'EXE handoff ZIP did not match the TXT or current JSON.' }

    Invoke-Checked -Program $exe -Arguments @('watch', $TestUrl, '--interval', '1', '--count', '2', '--output', 'watch')
    $watch = Read-JsonFile 'watch\summary.json'
    $samples = @(Get-Content -LiteralPath 'watch\samples.jsonl' -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
    if ($watch.sample_count -ne 2 -or $samples.Count -ne 2 -or
        @($samples | Where-Object { -not $_.sample.healthy }).Count -ne 0 -or
        -not (Test-Path -LiteralPath 'watch\index.html' -PathType Leaf)) { throw 'EXE watch report is incomplete.' }

    Invoke-Checked -Program $exe -Arguments @('diagnose', $TestUrl, '--connect-ip', $peer, '--output', 'diagnose')
    $diagnose = Read-JsonFile 'diagnose\summary.json'
    if ($diagnose.conditions.Count -ne 2 -or $diagnose.conditions[1].peer_ip -ne $peer -or
        -not (Test-Path -LiteralPath 'diagnose\index.html' -PathType Leaf)) { throw 'EXE diagnose report is incomplete.' }
    foreach ($condition in $diagnose.conditions) {
        if (-not $condition.healthy) { throw 'EXE diagnose did not receive a healthy HTTP response in both conditions.' }
    }
    Invoke-Checked -Program $exe -Arguments @('case', 'init', $TestUrl, '--output', 'case-run')
    Invoke-Checked -Program $exe -Arguments @('case', 'capture', 'case-run', 'baseline', '--from-json', 'baseline.json')
    Invoke-Checked -Program $exe -Arguments @('case', 'capture', 'case-run', 'incident', '--from-json', 'diagnose\direct.json')
    $caseSummary = Read-JsonFile 'case-run\summary.json'
    if ($caseSummary.samples.Count -ne 2 -or
        -not (Test-Path -LiteralPath 'case-run\handoff.zip' -PathType Leaf)) { throw 'EXE case handoff is incomplete.' }
} finally {
    Pop-Location
    $env:PATH = $previousPath
    $env:PYTHONPATH = $previousPythonPath
    $env:PYTHONHOME = $previousPythonHome
}

$candidate = Join-Path $root "dist\WebDiag-$version-$id"
New-Item -ItemType Directory -Path $candidate | Out-Null
$finalExe = Join-Path $candidate 'WebDiag.exe'
Copy-Item -LiteralPath $exe -Destination $finalExe
$hash = (Get-FileHash -LiteralPath $finalExe -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  WebDiag.exe" | Set-Content -LiteralPath (Join-Path $candidate 'SHA256SUMS.txt') -Encoding ASCII
Write-Output "EXE smoke tests passed ($exeVersion)."
Write-Output "Candidate: $finalExe"
Write-Output "Smoke results: $smoke"
