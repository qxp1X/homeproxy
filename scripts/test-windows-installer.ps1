# Installs the previous public release and the new installer on a disposable
# GitHub-hosted Windows runner: update, settings, running proxy, window, return
# to the previous version and uninstall. It changes HKLM, the firewall and
# Program Files, so it refuses to run anywhere else.
param(
  [Parameter(Mandatory = $true)][string]$Installer,
  [Parameter(Mandatory = $true)][string]$ExpectedVersion,
  [Parameter(Mandatory = $true)][string]$PreviousInstaller,
  [Parameter(Mandatory = $true)][string]$PreviousVersion,
  [Parameter(Mandatory = $true)][string]$OutputDirectory
)

$ErrorActionPreference = "Stop"
if ($env:GITHUB_ACTIONS -ne "true" -or $env:RUNNER_ENVIRONMENT -ne "github-hosted") {
  throw "This test installs and removes HomeProxy; run it only on a disposable GitHub-hosted runner."
}

$port = 18231
$appDir = Join-Path $env:ProgramFiles "HomeProxy"
$app = Join-Path $appDir "klidna-sit.exe"
$configDir = Join-Path $env:APPDATA "cz.klidnasit.desktop"
$settingsPath = Join-Path $configDir "settings.json"
$uninstallKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\HomeProxy"
$uninstallKey32 = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\HomeProxy"
$runKeys = @(
  "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
  "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)
$firewallRule = "HomeProxy proxy (cz.klidnasit.desktop)"
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

function Confirm-That([bool]$Condition, [string]$Message) {
  if (-not $Condition) { throw "FAIL $Message" }
  Write-Host "PASS $Message"
}

function Wait-Until([scriptblock]$Condition, [int]$Seconds = 60) {
  $deadline = (Get-Date).AddSeconds($Seconds)
  do {
    if (& $Condition) { return $true }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  return $false
}

function Install-Release([string]$Path, [string]$Version) {
  # Silent mode keeps the installed version in place, like "Do not uninstall".
  $process = Start-Process -FilePath $Path -ArgumentList "/S" -PassThru
  if (-not $process.WaitForExit(180000)) { throw "FAIL installer $Version did not finish" }
  Confirm-That ($process.ExitCode -eq 0) "installer $Version exits with 0"
  $key = @($uninstallKey, $uninstallKey32) | Where-Object { Test-Path $_ }
  Confirm-That (@($key).Count -eq 1) "exactly one HomeProxy is registered"
  Confirm-That ((Get-ItemProperty $key).DisplayVersion -eq $Version) "Windows lists version $Version"
  Confirm-That ((Get-Item -LiteralPath $app).VersionInfo.ProductVersion -eq $Version) "installed program is $Version"
  Confirm-That ((Get-RunEntry) -like "*klidna-sit.exe*--autostart*") "start after sign-in is registered"
  $rule = @(Get-NetFirewallRule -DisplayName $firewallRule -ErrorAction SilentlyContinue)
  Confirm-That ($rule.Count -eq 1 -and "$($rule[0].Profile)" -eq "Private") "one firewall rule, private networks only"
}

function Get-RunEntry {
  foreach ($key in $runKeys) {
    $value = (Get-ItemProperty -Path $key -ErrorAction SilentlyContinue).HomeProxy
    if ($value) { return $value }
  }
  return ""
}

function Stop-App {
  Get-Process -Name "klidna-sit" -ErrorAction SilentlyContinue | Stop-Process -Force
  if (-not (Wait-Until { -not (Get-Process -Name "klidna-sit" -ErrorAction SilentlyContinue) } 20)) {
    throw "FAIL HomeProxy did not stop"
  }
}

function Read-Settings { Get-Content -Raw -LiteralPath $settingsPath | ConvertFrom-Json }

# Names only: the settings file holds an access key and must never be printed.
function Confirm-SettingsKept($Before, [string]$When) {
  $after = Read-Settings
  $changed = @($Before.PSObject.Properties | Where-Object {
      (ConvertTo-Json -InputObject $_.Value -Depth 20 -Compress) -cne
      (ConvertTo-Json -InputObject $after.($_.Name) -Depth 20 -Compress)
    } | ForEach-Object Name)
  Confirm-That ($changed.Count -eq 0) "settings are unchanged $When (changed: $($changed -join ', '))"
}

function Start-App([string]$Version) {
  Start-Process -FilePath $app | Out-Null
  $window = Wait-Until {
    @(Get-Process -Name "klidna-sit" -ErrorAction SilentlyContinue |
        Where-Object { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -eq "HomeProxy" }).Count -eq 1
  }
  Confirm-That $window "HomeProxy $Version opens its window"
  # The default filter answers 403 for a known ad host, without leaving the PC.
  $script:code = ""
  $answers = Wait-Until {
    $script:code = & curl.exe -s -o NUL -w "%{http_code}" --max-time 5 --noproxy "" -x "http://127.0.0.1:$port" "http://doubleclick.net/"
    $script:code -eq "403"
  }
  Confirm-That $answers "HomeProxy $Version resumes the proxy and filters ads (HTTP $script:code)"
}

function Save-Screenshot([string]$Name) {
  # Evidence only: a runner without a desktop must not fail the release.
  try {
    Start-Sleep -Seconds 3
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bitmap = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
    $bitmap.Save((Join-Path $OutputDirectory "$Name.png"))
    $graphics.Dispose()
    $bitmap.Dispose()
  } catch {
    Write-Host "INFO screenshot $Name is not available: $($_.Exception.Message)"
  }
}

Write-Host "Windows: $((Get-CimInstance Win32_OperatingSystem).Caption)"
Confirm-That (-not (Test-Path $configDir) -and -not (Test-Path $app)) "the runner has no HomeProxy yet"

Install-Release $PreviousInstaller $PreviousVersion
Start-Process -FilePath $app | Out-Null
Confirm-That (Wait-Until { Test-Path -LiteralPath $settingsPath }) "first start creates settings"
Stop-App
$settings = Read-Settings
$settings.enabled = $true
$settings.proxyPort = $port
$settings.proxyPassword = "fixture-only-password"
$settings.deniedClientIps = @("192.168.77.60")
[System.IO.File]::WriteAllText($settingsPath, (ConvertTo-Json -InputObject $settings -Depth 20))
Start-App $PreviousVersion
$before = Read-Settings
Confirm-That ($before.enabled -and @($before.deniedClientIps).Count -eq 1) "$PreviousVersion accepts the prepared settings"

# The previous version keeps running, as it would on a household computer.
Install-Release $Installer $ExpectedVersion
Confirm-That (-not (Get-Process -Name "klidna-sit" -ErrorAction SilentlyContinue)) "the installer closed the running program"
Start-App $ExpectedVersion
Save-Screenshot "window-$ExpectedVersion"
Confirm-SettingsKept $before "after the update to $ExpectedVersion"
Stop-App

Install-Release $PreviousInstaller $PreviousVersion
Start-App $PreviousVersion
Confirm-SettingsKept $before "after the return to $PreviousVersion"
Stop-App

Install-Release $Installer $ExpectedVersion
Start-Process -FilePath (Join-Path $appDir "uninstall.exe") -ArgumentList "/S" | Out-Null
Confirm-That (Wait-Until { -not (Test-Path $app) }) "uninstall removes the program"
Confirm-That (Wait-Until { -not (Test-Path $uninstallKey) -and -not (Test-Path $uninstallKey32) } 20) "uninstall removes the Windows entry"
Confirm-That ((Get-RunEntry) -eq "") "uninstall removes the start after sign-in"
Confirm-That (@(Get-NetFirewallRule -DisplayName $firewallRule -ErrorAction SilentlyContinue).Count -eq 0) "uninstall removes the firewall rule"
Confirm-SettingsKept $before "after uninstall"
Write-Host "All Windows installer checks passed."
