<#
Start Shadowfax on this computer (v0.49).

    .\start-shadowfax.bat               (or double-click it)
    .\start-shadowfax.bat -Port 8080 -NoBrowser

The first run sets everything up: a Python environment in .venv next to this
file, the server's packages, and the dashboard (built with Node.js if it's
installed; the server bundle from a GitHub release already has it built).
Later runs only check that nothing has changed, then start straight away.

Your data lives in %LOCALAPPDATA%\Shadowfax\shadowfax.db, outside this folder,
so replacing the code with a newer version leaves it alone. An older setup
that already has shadowfax.db next to this file keeps using that one.

Ctrl+C stops the server within a few seconds, even with the dashboard open.

Written for Windows PowerShell 5.1, the one every Windows 10 and 11 PC has,
so it uses nothing newer, and plain ASCII only (5.1 reads a file without a
byte order mark as the system code page). It also avoids the cmdlets that
5.1 can lose when it's started from the newer PowerShell 7 (Get-FileHash,
Invoke-WebRequest): the .NET classes underneath them are always there.
#>
param(
    [int]$Port = 8000,
    [string]$DataDir = "",
    [switch]$NoBrowser
)

$ErrorActionPreference = "Continue"
$here = $PSScriptRoot
Set-Location $here
$onWindows = $env:OS -eq "Windows_NT"
$url = "http://127.0.0.1:$Port"

function Say([string]$text) { Write-Host "[shadowfax] $text" }
function Fail([string]$text) {
    Write-Host "[shadowfax] $text" -ForegroundColor Red
    exit 1
}

function Test-Running([string]$address) {
    try {
        $request = [System.Net.WebRequest]::Create("$address/healthz")
        $request.Timeout = 2000
        $response = $request.GetResponse()
        $ok = [int]$response.StatusCode -eq 200
        $response.Close()
        return $ok
    } catch {
        return $false
    }
}

function Get-Sha256([string]$path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha.ComputeHash([System.IO.File]::ReadAllBytes($path))).Replace("-", "")
    } finally {
        $sha.Dispose()
    }
}

# 0. Already running? Then just open it.
if (Test-Running $url) {
    Say "Shadowfax is already running at $url"
    if (-not $NoBrowser) { Start-Process $url }
    exit 0
}

# 1. A released Python new enough to run the server (3.10 or newer). The "py"
# launcher first, asked for each version newest first, since "py -3" alone
# picks the newest installed even when that's a pre-release, and "python" on a
# fresh Windows can be the Microsoft Store stub. A pre-release is used only if
# there's nothing else.
function Find-Python {
    $candidates = @()
    foreach ($minor in 14, 13, 12, 11, 10) { $candidates += @{ Exe = "py"; Pre = @("-3.$minor") } }
    $candidates += @(@{ Exe = "python"; Pre = @() }, @{ Exe = "python3"; Pre = @() }, @{ Exe = "py"; Pre = @("-3") })
    $fallback = $null
    foreach ($c in $candidates) {
        if (-not (Get-Command $c.Exe -ErrorAction SilentlyContinue)) { continue }
        $args_ = $c.Pre + @("-c", "import sys; v = sys.version_info; print('%d.%d %s' % (v[0], v[1], v[3]))")
        $answer = ""
        try { $answer = (& $c.Exe @args_ 2>$null | Out-String).Trim() } catch { continue }
        if ($LASTEXITCODE -ne 0 -or -not $answer) { continue }
        $version, $level = $answer.Split(" ")
        $parts = $version.Split(".")
        if ($parts.Count -ge 2 -and [int]$parts[0] -eq 3 -and [int]$parts[1] -ge 10) {
            $found = @{ Exe = $c.Exe; Pre = $c.Pre; Version = $version }
            if ($level -eq "final") { return $found }
            if (-not $fallback) { $fallback = $found }
        }
    }
    return $fallback
}

$venv = Join-Path $here ".venv"
if ($onWindows) { $venvPython = Join-Path $venv "Scripts\python.exe" } else { $venvPython = Join-Path $venv "bin/python" }

if (-not (Test-Path $venvPython)) {
    $python = Find-Python
    if (-not $python) {
        Fail "Shadowfax needs Python 3.10 or newer. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), then run this again."
    }
    Say "setting up a Python $($python.Version) environment in .venv (first run only)"
    $venvArgs = $python.Pre + @("-m", "venv", $venv)
    & $python.Exe @venvArgs
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $venvPython)) { Fail "couldn't create the Python environment in $venv" }
}

# 2. The server's packages, installed again only when requirements.txt changes.
$requirements = Join-Path $here "requirements.txt"
$stamp = Join-Path $venv "shadowfax-requirements.sha256"
$wanted = Get-Sha256 $requirements
$have = ""
if (Test-Path $stamp) { $have = [System.IO.File]::ReadAllText($stamp).Trim() }
if ($have -ne $wanted) {
    Say "installing the server's packages (this takes a minute the first time)"
    & $venvPython -m pip install --disable-pip-version-check --quiet -r $requirements
    if ($LASTEXITCODE -ne 0) { Fail "installing the packages failed; the messages above say why" }
    [System.IO.File]::WriteAllText($stamp, $wanted)
}

# 3. The dashboard. A release's server bundle has it built already; from a
# copy of the repository it's built here if Node.js is installed. Its
# production settings (frontend/.env.production) make it talk to the server
# that serves it.
$dashboard = Join-Path $here "frontend\dist\index.html"
if (-not (Test-Path $dashboard)) {
    if (Get-Command npm -ErrorAction SilentlyContinue) {
        Say "building the dashboard (first run only)"
        Push-Location (Join-Path $here "frontend")
        & npm ci --no-audit --no-fund
        $ok = $LASTEXITCODE -eq 0
        if ($ok) { & npm run build; $ok = $LASTEXITCODE -eq 0 }
        Pop-Location
        if (-not $ok) { Fail "building the dashboard failed; the messages above say why" }
    } else {
        Say "there's no dashboard build here, and Node.js isn't installed to build one."
        Say "The server and its API will still run. For the dashboard, either install Node.js"
        Say "from https://nodejs.org and run this again, or use the Shadowfax-Server zip from"
        Say "https://github.com/jh-infosec/Shadowfax/releases, which has it built."
    }
}

# 4. Where the data lives.
if (-not $env:SHADOWFAX_DB -and -not $env:SHADOWFAX_DATABASE_URL) {
    $legacy = Join-Path $here "shadowfax.db"
    if (Test-Path $legacy) {
        $env:SHADOWFAX_DB = $legacy
    } else {
        if (-not $DataDir) {
            if ($env:LOCALAPPDATA) { $base = $env:LOCALAPPDATA } else { $base = Join-Path $HOME ".local/share" }
            $DataDir = Join-Path $base "Shadowfax"
        }
        New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
        $env:SHADOWFAX_DB = Join-Path $DataDir "shadowfax.db"
    }
}
Say "data: $env:SHADOWFAX_DB"
# The desktop app starts Shadowfax by itself (v1.58). This tells it which data
# file is yours, so it carries on with the same one.
if ($env:SHADOWFAX_DB -and $env:LOCALAPPDATA) {
    try {
        $noteDir = Join-Path $env:LOCALAPPDATA "Shadowfax"
        New-Item -ItemType Directory -Force -Path $noteDir | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $noteDir "database.txt"), [System.IO.Path]::GetFullPath($env:SHADOWFAX_DB))
    } catch { }
}

# 5. Open the dashboard once the server answers.
if (-not $NoBrowser) {
    Start-Job -ScriptBlock {
        param($address)
        for ($i = 0; $i -lt 60; $i++) {
            try {
                $request = [System.Net.WebRequest]::Create("$address/healthz")
                $request.Timeout = 2000
                $response = $request.GetResponse()
                $response.Close()
                Start-Process $address
                return
            } catch { }
            Start-Sleep -Seconds 1
        }
    } -ArgumentList $url | Out-Null
}

# 6. Run it. Only this computer can reach it (127.0.0.1). The short graceful
# shutdown is what lets Ctrl+C work with the dashboard's live connection open.
Say "Shadowfax is starting at $url  (Ctrl+C to stop)"
& $venvPython -m uvicorn app:app --host 127.0.0.1 --port $Port --timeout-graceful-shutdown 3
exit $LASTEXITCODE
