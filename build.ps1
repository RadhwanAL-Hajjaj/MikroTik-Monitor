# Builds dist\MikroTikMonitor.exe, a single-file Windows app with no console window.
# Requires Python 3.10+ and PyInstaller (python -m pip install pyinstaller).
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$source = "mikrotik_monitor-v7.py"
$name = "MikroTikMonitor"

python -c "import PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Error "PyInstaller is not installed. Run: python -m pip install pyinstaller"
}

$icon = Join-Path $PSScriptRoot "app.ico"
if (-not (Test-Path $icon)) { python make_icon.py $icon }

# Bundle oui.txt / manuf if you keep one next to the script for full vendor names.
$extra = @()
foreach ($f in @("oui.txt", "manuf")) {
    if (Test-Path $f) { $extra += @("--add-data", "$(Join-Path $PSScriptRoot $f);.") }
}

python -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name $name --icon $icon `
    --distpath dist --workpath build --specpath build `
    @extra $source

if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed." }
Copy-Item THIRD_PARTY_NOTICES.md dist\ -Force
Write-Host ""
Write-Host "Built: $(Resolve-Path "dist\$name.exe")"
