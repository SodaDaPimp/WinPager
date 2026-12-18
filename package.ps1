# WinPager portable package
# Builds WinPager (Release), runs the unit tests, then makes the public release (no source code):
#   dist\WinPager <version>\                      WinPager.exe, assets\oui.txt, payloads\, ringtones\,
#                                                 HOW TO USE WINPAGER.txt, THIRD-PARTY NOTICES.txt,
#                                                 convert_payload.ps1 + "Convert Pager Payloads.bat"
#   dist\WinPager <version> - Public Release.zip   that folder, zipped
#
# Run from PowerShell in this folder:
#   powershell -ExecutionPolicy Bypass -File .\package.ps1
# Options:
#   -Msvc       build with Visual Studio 2022 instead of MinGW
#   -NoBuild    package the exe that is already built
#   -BuildDir   build folder to use (default: build, or build-msvc with -Msvc)
param(
    [switch]$Msvc,
    [switch]$NoBuild,
    [string]$BuildDir = ""
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
Set-Location $root
if (-not $BuildDir) { $BuildDir = if ($Msvc) { 'build-msvc' } else { 'build' } }
$build = Join-Path $root $BuildDir
$dist = Join-Path $root 'dist'

function Step([string]$text) { Write-Host ''; Write-Host "== $text" -ForegroundColor Cyan }
function Fail([string]$text) { Write-Host ''; Write-Host "PACKAGE FAILED: $text" -ForegroundColor Red; exit 1 }
function Run([string]$exe, [string[]]$arguments) {
    & $exe @arguments
    if ($LASTEXITCODE -ne 0) { Fail "$([IO.Path]::GetFileName($exe)) exited with code $LASTEXITCODE" }
}

# ---- tools: cmake + ninja + a compiler (WinLibs from winget, or what is on PATH)
$winlibs = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin'
if (Test-Path (Join-Path $winlibs 'g++.exe')) { $env:PATH = "$winlibs;$env:PATH" }

if (-not $NoBuild) {
    foreach ($tool in 'cmake', 'ninja') {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            Fail "$tool not found. Install it with:  winget install BrechtSanders.WinLibs.POSIX.UCRT"
        }
    }
    if ($Msvc) {
        Step 'Building with Visual Studio'
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (-not (Test-Path $vswhere)) { Fail 'Visual Studio was not found (no vswhere.exe).' }
        $vcvars = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Auxiliary\Build\vcvars64.bat'
        if (-not $vcvars) { Fail 'Visual Studio has no C++ tools (Desktop development with C++).' }
        # Take the compiler environment from vcvars64.bat into this PowerShell.
        $envDump = & cmd.exe /d /c "`"$vcvars`" >nul 2>nul && set"
        if ($LASTEXITCODE -ne 0) { Fail 'vcvars64.bat failed' }
        foreach ($line in $envDump) {
            $eq = $line.IndexOf('=')
            if ($eq -gt 0) { Set-Item -Path ("env:" + $line.Substring(0, $eq)) -Value $line.Substring($eq + 1) }
        }
        Run 'cmake' @('-S', '.', '-B', $build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
            '-DCMAKE_C_COMPILER=cl', '-DCMAKE_CXX_COMPILER=cl', '-DCMAKE_RC_COMPILER=rc')
    } else {
        if (-not (Get-Command 'g++' -ErrorAction SilentlyContinue)) {
            Fail 'g++ not found. Install it with:  winget install BrechtSanders.WinLibs.POSIX.UCRT   (or use -Msvc)'
        }
        Step 'Building with MinGW g++'
        Run 'cmake' @('-S', '.', '-B', $build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
            '-DCMAKE_C_COMPILER=gcc', '-DCMAKE_CXX_COMPILER=g++', '-DCMAKE_RC_COMPILER=windres')
    }
    Run 'ninja' @('-C', $build)

    Step 'Running unit tests'
    Run (Join-Path $build 'test_core.exe') @()
}

$exe = Join-Path $build 'WinPager.exe'
if (-not (Test-Path $exe)) { Fail "$exe is missing - build first (run without -NoBuild)." }
$version = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
if (-not $version) { Fail "$exe has no version" }
$stage = Join-Path $dist "WinPager $version"
$zip = Join-Path $dist "WinPager $version - Public Release.zip"

# ---- stage
Step "Staging $stage"
if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'assets') | Out-Null
Copy-Item -LiteralPath $exe -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'assets\oui.txt') -Destination (Join-Path $stage 'assets')
Copy-Item -LiteralPath (Join-Path $root 'HOW TO USE WINPAGER.txt') -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'THIRD-PARTY NOTICES.txt') -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'tools\convert_payload.ps1') -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'tools\Convert Pager Payloads.bat') -Destination $stage

# The exe writes its sample payloads and ringtones beside itself, then quits.
$p = Start-Process -FilePath (Join-Path $stage 'WinPager.exe') -ArgumentList '--install-samples' -Wait -PassThru -WindowStyle Hidden
if ($p.ExitCode -ne 0) { Fail "WinPager --install-samples exited with code $($p.ExitCode)" }
foreach ($need in 'payloads\user', 'payloads\recon', 'payloads\alerts', 'ringtones') {
    if (-not (Test-Path (Join-Path $stage $need))) { Fail "$need was not created" }
}

# ---- the payload converter: convert a small payload.sh beside the package and compile it
Step 'Checking the payload converter'
$check = Join-Path $dist 'converter-check'
if (Test-Path $check) { Remove-Item -LiteralPath $check -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $check 'in\hello') | Out-Null
[IO.File]::WriteAllText((Join-Path $check 'in\hello\payload.sh'),
    "#!/bin/bash`n# Title: Hello`nfor i in 1 2 3; do`n  LOG green `"hello `$i`"`ndone`nexit 0`n")
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $stage 'convert_payload.ps1') `
    -Path (Join-Path $check 'in') -OutDir (Join-Path $check 'out') | Out-Host
if ($LASTEXITCODE -ne 0) { Fail "convert_payload.ps1 exited with code $LASTEXITCODE" }
if (-not (Test-Path (Join-Path $check 'out\user\general\hello.lua'))) { Fail 'convert_payload.ps1 wrote no hello.lua' }
Remove-Item -LiteralPath $check -Recurse -Force

# ---- zip
Step "Zipping $zip"
if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -LiteralPath $stage -DestinationPath $zip -CompressionLevel Optimal

$files = Get-ChildItem -LiteralPath $stage -Recurse -File
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
Write-Host ''
Write-Host "Done: $zip" -ForegroundColor Green
Write-Host ("  WinPager {0}   {1} files   {2:N0} KB zipped" -f $version, $files.Count, ((Get-Item $zip).Length / 1KB))
Write-Host "  SHA-256 $hash"
exit 0
