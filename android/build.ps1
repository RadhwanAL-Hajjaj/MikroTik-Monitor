# Builds dist\MikroTikMonitor.apk (release build, signed with this PC's Android debug key).
# Needs Android Studio's SDK and JDK; works offline once Gradle has cached its dependencies.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not $env:JAVA_HOME) {
    $studioJbr = "$env:ProgramFiles\Android\Android Studio\jbr"
    if (Test-Path $studioJbr) { $env:JAVA_HOME = $studioJbr } else { throw "Set JAVA_HOME to a JDK 17+ (Android Studio's jbr works)." }
}
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }
if (-not (Test-Path $sdk)) { throw "Android SDK not found. Install Android Studio or set ANDROID_HOME." }
"sdk.dir=$($sdk.Replace('\', '\\'))" | Set-Content -Encoding ASCII local.properties

python sync_ui.py
if ($LASTEXITCODE -ne 0) { throw "Copying the UI from the desktop app failed." }

$gradleArgs = @("assembleRelease", "--console=plain") + $args
# Use the SDK's own aapt2 so the build doesn't need to download one from Maven.
$aapt2 = Get-ChildItem "$sdk\build-tools" -Directory | Sort-Object { [version]($_.Name -replace '[^0-9.]', '') } -Descending |
    ForEach-Object { Join-Path $_.FullName "aapt2.exe" } | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($aapt2) { $gradleArgs += "-Pandroid.aapt2FromMavenOverride=$aapt2" }
if (Test-Path ".\gradlew.bat") {
    & .\gradlew.bat @gradleArgs
} else {
    $gradle = Get-ChildItem "$env:USERPROFILE\.gradle\wrapper\dists\gradle-8.9-bin" -Recurse -Filter gradle.bat -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $gradle) { throw "Gradle 8.9 not found. Open this folder in Android Studio once, or install Gradle." }
    & $gradle.FullName @gradleArgs
}
if ($LASTEXITCODE -ne 0) { throw "Gradle build failed." }

New-Item -ItemType Directory -Force ..\dist | Out-Null
Copy-Item app\build\outputs\apk\release\app-release.apk ..\dist\MikroTikMonitor.apk -Force
Copy-Item ..\THIRD_PARTY_NOTICES.md ..\dist\ -Force
Write-Host ""
Write-Host "Built: $(Resolve-Path ..\dist\MikroTikMonitor.apk)"
