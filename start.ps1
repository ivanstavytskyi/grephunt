# Starts the GrepHunt console on this computer: installs what is missing, builds the UI, opens the browser.
# Run it with start.cmd (double click). Safe to run again: finished steps are skipped.
$ErrorActionPreference = 'Continue'
Set-Location -LiteralPath $PSScriptRoot

function Step($text) { Write-Host "==> $text" -ForegroundColor Cyan }
function Fail($text) { Write-Host "ERROR: $text" -ForegroundColor Red; exit 1 }

$port = if ($env:GREPHUNT_PORT) { $env:GREPHUNT_PORT } else { '4000' }
$url = "http://127.0.0.1:$port"

function Test-Console {
    try { Invoke-RestMethod -Uri "$url/api/scans" -TimeoutSec 2 | Out-Null; return $true } catch { return $false }
}

if (Test-Console) {
    Step "GrepHunt is already running at $url"
    Start-Process $url
    exit 0
}

# --- Python 3.11 or newer -------------------------------------------------------
Step 'Looking for Python 3.11+'
$python = $null
$candidates = @(@('py', '-3.13'), @('py', '-3.12'), @('py', '-3.11'), @('python'), @('python3'), @('py', '-3'))
foreach ($candidate in $candidates) {
    $exe = $candidate[0]
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
    $pre = @($candidate | Select-Object -Skip 1)
    $found = & $exe @pre -c "import sys; print(sys.executable if sys.version_info >= (3, 11) else '')" 2>$null
    if ($LASTEXITCODE -eq 0 -and $found) { $python = "$found".Trim(); break }
}
if (-not $python) { Fail 'Python 3.11+ was not found. Install it: winget install Python.Python.3.12' }
Write-Host "    $python"

if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    Fail 'Node.js was not found. Install it: winget install OpenJS.NodeJS.LTS'
}

# --- Python packages ------------------------------------------------------------
$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPython)) {
    Step 'Creating the Python environment (.venv)'
    & $python -m venv .venv
    if ($LASTEXITCODE -ne 0) { Fail 'Could not create .venv' }
}
$marker = Join-Path $PSScriptRoot '.venv\requirements.sha256'
$wanted = (Get-FileHash requirements.txt -Algorithm SHA256).Hash
$have = if (Test-Path $marker) { (Get-Content $marker -Raw).Trim() } else { '' }
if ($wanted -ne $have) {
    Step 'Installing Python packages'
    & $venvPython -m pip install --disable-pip-version-check -q -r requirements.txt
    if ($LASTEXITCODE -ne 0) { Fail 'pip install failed, see the message above' }
    Set-Content -Path $marker -Value $wanted
}

# --- Web console ----------------------------------------------------------------
$dist = Join-Path $PSScriptRoot 'web\dist\index.html'
$newest = Get-ChildItem web\src, web\public, web\index.html, web\package-lock.json -Recurse -File |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
$stale = (-not (Test-Path $dist)) -or ($newest.LastWriteTime -gt (Get-Item $dist).LastWriteTime)
if ($stale) {
    Push-Location web
    $installed = 'node_modules\.package-lock.json'
    if ((-not (Test-Path $installed)) -or ((Get-Item package-lock.json).LastWriteTime -gt (Get-Item $installed -Force).LastWriteTime)) {
        Step 'Installing web packages (npm ci)'
        & npm ci --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) { Pop-Location; Fail 'npm ci failed, see the message above' }
    }
    Step 'Building the web console'
    & npm run build
    $built = $LASTEXITCODE
    Pop-Location
    if ($built -ne 0) { Fail 'The web build failed, see the message above' }
}

# --- Docker ---------------------------------------------------------------------
function Test-Docker { & docker info *> $null; return ($LASTEXITCODE -eq 0) }
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host 'WARNING: Docker was not found. The console opens, but scans will not run.' -ForegroundColor Yellow
}
elseif (-not (Test-Docker)) {
    $desktop = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (Test-Path $desktop) {
        Step 'Starting Docker Desktop (up to 3 minutes)'
        Start-Process $desktop
        $deadline = (Get-Date).AddMinutes(3)
        while ((Get-Date) -lt $deadline -and -not (Test-Docker)) { Start-Sleep -Seconds 4 }
    }
    if (-not (Test-Docker)) {
        Write-Host 'WARNING: Docker is not running. The console opens, but scans will fail until it is up.' -ForegroundColor Yellow
    }
}

# --- Run ------------------------------------------------------------------------
Step "Starting GrepHunt at $url  (Ctrl+C stops it)"
$opener = Start-Job -ArgumentList $url -ScriptBlock {
    param($address)
    foreach ($attempt in 1..60) {
        try { Invoke-RestMethod -Uri "$address/api/scans" -TimeoutSec 2 | Out-Null; Start-Process $address; break }
        catch { Start-Sleep -Seconds 1 }
    }
}
& $venvPython -m grephunt serve
$code = $LASTEXITCODE
Remove-Job $opener -Force -ErrorAction SilentlyContinue
exit $code
