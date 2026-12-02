<#
  One-command setup and run for Repository Auditor on Windows (CS4471A Group 4).

    .\start.ps1           check prerequisites, download any missing scanning tools, install the extension,
                          create the sample project, start both registries and all five scanners, open VS Code
    .\start.ps1 -Azure    use our Azure deployment, looked up with the Azure CLI (deployer's machine, needs `az login`)
    .\start.ps1 -Cloud <registry A URL>,<registry B URL>
                          use a running deployment by its URLs (anyone; no Azure account needed)
    .\start.ps1 -Yes      download missing scanning tools without asking

  If Windows blocks the script:  powershell -ExecutionPolicy Bypass -File .\start.ps1
  Press Ctrl+C to stop the local services. Works in Windows PowerShell 5.1 and PowerShell 7.
#>
param([switch]$Azure, [string[]]$Cloud, [switch]$Yes)
if ($Cloud -and $Cloud.Count -ne 2) { Write-Host "usage: .\start.ps1 -Cloud <registry A URL>,<registry B URL>"; exit 1 }
# "Continue": in Windows PowerShell 5.1, "Stop" turns any stderr line from a native command (az, git, python)
# into a fatal error. Failures that matter are checked explicitly instead.
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"   # Invoke-WebRequest is very slow with the progress bar on 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Root = $PSScriptRoot
Set-Location $Root
$Demo = Join-Path $Root "demo-project"
$Vsix = Join-Path (Join-Path $Root "dist") "repository-auditor-0.1.0.vsix"
$Tools = Join-Path $Root ".tools"
$Ports = 8701, 8702, 8711, 8712, 8713, 8714, 8715

function Step($m) { Write-Host ""; Write-Host "==> $m" -ForegroundColor Cyan }
function Ok($m) { Write-Host "    ok: $m" }
function Note($m) { Write-Host "    note: $m" -ForegroundColor Yellow }
function Die($m) { Write-Host "    error: $m" -ForegroundColor Red; exit 1 }
function Has($name) { [bool](Get-Command $name -ErrorAction SilentlyContinue) }

# ---------------------------------------------------------------- 1. prerequisites
Step "Checking prerequisites"
$Py = $null
foreach ($cand in @(@{ exe = "py"; args = @("-3") }, @{ exe = "python"; args = @() }, @{ exe = "python3"; args = @() })) {
  if (-not (Has $cand.exe)) { continue }
  try {
    $ver = & $cand.exe @($cand.args + @("-c", "import sys; print('%d.%d' % sys.version_info[:2])")) 2>$null
    if ($LASTEXITCODE -eq 0 -and $ver -match '^\d+\.\d+$') { $Py = $cand; break }
  } catch { }
}
if (-not $Py) { Die "Python 3.10 or later is not installed (https://www.python.org/downloads/ - tick 'Add python.exe to PATH')" }
if ([version]$ver -lt [version]"3.10") { Die "Python 3.10 or later is needed (found $ver)" }
function Python { & $Py.exe @($Py.args + $args) }
Ok "Python $ver"
if (-not (Has "git")) { Die "git is not installed (https://git-scm.com/download/win)" }
Ok "git"

$Code = (Get-Command code -ErrorAction SilentlyContinue).Source
foreach ($p in @("$env:LOCALAPPDATA\Programs\Microsoft VS Code\bin\code.cmd", "$env:ProgramFiles\Microsoft VS Code\bin\code.cmd")) {
  if (-not $Code -and (Test-Path $p)) { $Code = $p }
}
if ($Code) { Ok ("VS Code " + (& $Code --version | Select-Object -First 1)) } else { Note "VS Code was not found: install it from https://code.visualstudio.com" }

# ---------------------------------------------------------------- 2. scanning tools (local mode)
$Downloads = [ordered]@{
  "gitleaks"    = "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip"
  "trivy"       = "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_windows-64bit.zip"
  "dyff"        = "https://github.com/homeport/dyff/releases/download/v1.12.0/dyff_1.12.0_windows_amd64.tar.gz"
  "osv-scanner" = "https://github.com/google/osv-scanner/releases/download/v2.7.0/osv-scanner_windows_amd64.exe"
  "zizmor"      = "pypi:zizmor==1.32.0"
}

function Install-Tool($name, $url) {
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ("ra-" + [guid]::NewGuid())
  New-Item -ItemType Directory -Path $tmp | Out-Null
  try {
    if ($url -like "pypi:*") {
      # zizmor ships its Windows binary inside a wheel; take the .exe out of it (no pip needed)
      $info = Invoke-RestMethod "https://pypi.org/pypi/zizmor/1.32.0/json" -ErrorAction Stop
      $wheel = ($info.urls | Where-Object { $_.filename -like "*win_amd64.whl" } | Select-Object -First 1).url
      Invoke-WebRequest $wheel -OutFile (Join-Path $tmp "z.zip") -UseBasicParsing -ErrorAction Stop
      Expand-Archive (Join-Path $tmp "z.zip") -DestinationPath (Join-Path $tmp "x") -ErrorAction Stop
      Copy-Item (Join-Path $tmp "x\zizmor-1.32.0.data\scripts\zizmor.exe") $Tools -ErrorAction Stop
    } elseif ($url -like "*.exe") {
      Invoke-WebRequest $url -OutFile (Join-Path $Tools "$name.exe") -UseBasicParsing -ErrorAction Stop
    } elseif ($url -like "*.zip") {
      Invoke-WebRequest $url -OutFile (Join-Path $tmp "t.zip") -UseBasicParsing -ErrorAction Stop
      Expand-Archive (Join-Path $tmp "t.zip") -DestinationPath (Join-Path $tmp "x") -ErrorAction Stop
      Copy-Item (Join-Path $tmp "x\$name.exe") $Tools -ErrorAction Stop
    } else {
      Invoke-WebRequest $url -OutFile (Join-Path $tmp "t.tar.gz") -UseBasicParsing -ErrorAction Stop
      tar -xzf (Join-Path $tmp "t.tar.gz") -C $tmp     # tar.exe is built into Windows 10 and later
      Copy-Item (Join-Path $tmp "$name.exe") $Tools -ErrorAction Stop
    }
    Ok "downloaded $name"
  } catch {
    Note "could not download ${name}: $($_.Exception.Message)"
  } finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  }
}

if (-not $Azure -and -not $Cloud) {
  New-Item -ItemType Directory -Path $Tools -Force | Out-Null
  $env:PATH = "$Tools;$env:PATH"      # tools downloaded here are used by this run only; nothing system-wide changes
  $missing = @($Downloads.Keys | Where-Object { -not (Has $_) })
  if ($missing.Count -eq 0) {
    Ok "scanning tools: dyff, gitleaks, trivy, zizmor, osv-scanner"
  } else {
    $answer = "n"
    if ($Yes) { $answer = "y" } else { $answer = Read-Host "    Missing scanning tools: $($missing -join ', '). Download the official releases into .tools\ now? [Y/n]"; if (-not $answer) { $answer = "y" } }
    if ($answer -match '^[Yy]') { foreach ($t in $missing) { Install-Tool $t $Downloads[$t] } }
    else { Note "not installed: $($missing -join ', ') (those scanners will report status error)" }
  }
} elseif ($Azure) {
  if (-not (Has "az")) { Die "the Azure CLI is not installed (winget install Microsoft.AzureCLI)" }
  $acct = az account show --query name -o tsv 2>$null
  if ($LASTEXITCODE -ne 0) { Die "not signed in to Azure: run 'az login' first" }
  Ok "Azure: $acct"
}

# ---------------------------------------------------------------- 3. extension
Step "Installing the VS Code extension"
if (-not (Test-Path $Vsix)) {
  if (-not (Has "npm")) { Die "dist\repository-auditor-0.1.0.vsix is missing and Node.js is not installed to build it" }
  Write-Host "    building it from source (one-time)"
  Push-Location (Join-Path $Root "extension")
  try {
    npm install --silent; if ($LASTEXITCODE) { throw "npm install failed" }
    npm run --silent compile; if ($LASTEXITCODE) { throw "compile failed" }
    npx --yes -p node@20 -p "@vscode/vsce@2.32.0" -- vsce package --skip-license --allow-missing-repository -o $Vsix | Out-Null
    if ($LASTEXITCODE) { throw "packaging failed" }
  } catch { Die "extension build failed: $_" } finally { Pop-Location }
}
if ($Code) {
  & $Code --install-extension $Vsix --force *> $null
  if ($LASTEXITCODE -eq 0) { Ok "Repository Auditor extension installed" } else { Note "install it from the Extensions view: ... > Install from VSIX > $Vsix" }
}

# ---------------------------------------------------------------- 4. sample project
Step "Preparing the sample project"
if (-not (Test-Path (Join-Path $Demo ".git"))) {
  New-Item -ItemType Directory -Path $Demo -Force | Out-Null
  $src = Join-Path (Join-Path $Root "demo") "sample_project"
  Copy-Item (Join-Path $src "make_demo.py"), (Join-Path $src "README.md") $Demo -ErrorAction Stop
  Copy-Item (Join-Path $src "gitignore.txt") (Join-Path $Demo ".gitignore") -ErrorAction Stop
  Push-Location $Demo
  try {
    Python make_demo.py | Out-Null
    if ($LASTEXITCODE) { throw "make_demo.py failed" }
    git init -q; git add -A; git reset -q config/.env
    git -c user.name=demo -c user.email=demo@example.invalid -c core.autocrlf=false commit -qm "Sample project with planted issues"
    if ($LASTEXITCODE) { throw "git commit failed" }
  } catch { Die "could not create the sample project: $_" } finally { Pop-Location }
  Ok "created demo-project\ (planted problems for every scanner; secrets are random fakes)"
} else {
  Ok "demo-project\ already exists (delete it to start fresh)"
}

function Write-Settings($a, $b) {
  $dir = Join-Path $Demo ".vscode"
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  $json = "{`n  ""repositoryAuditor.registries"": [""$a"", ""$b""],`n  ""repositoryAuditor.customProfile"": { ""failAt"": ""high"", ""requiredKeys"": [""service.tls.enabled"", ""service.replicas""] }`n}`n"
  [IO.File]::WriteAllText((Join-Path $dir "settings.json"), $json)    # UTF-8 without a byte-order mark
}
function Open-VSCode { if ($Code) { & $Code $Demo } }

# ---------------------------------------------------------------- 5a. cloud
if ($Azure -or $Cloud) {
  if ($Azure) {
    Step "Using the Azure deployment"
    $domain = az containerapp env show -n ra-env -g repo-auditor --query properties.defaultDomain -o tsv 2>$null
    if (-not $domain) { Die "no Azure deployment found (deploy it first with deploy/azure.sh up from macOS, Linux or WSL)" }
    $A = "https://ra-registry-a.$domain"; $B = "https://ra-registry-b.$domain"
  } else {
    Step "Using the deployment at the given URLs"
    $A = $Cloud[0].TrimEnd("/"); $B = $Cloud[1].TrimEnd("/")
  }
  Write-Settings $A $B
  Ok "Registry A: $A"; Ok "Registry B: $B"
  Python (Join-Path "deploy" "smoke_test.py") $A $B | Select-Object -Last 1 | ForEach-Object { "    $_" }
  if ($Azure) {
    $token = az containerapp secret show -n ra-registry-b -g repo-auditor --secret-name regtoken --query value -o tsv 2>$null
    if ($token) { Set-Clipboard -Value $token.Trim(); Ok "registration token copied to the clipboard (paste it when the System view asks)" }
  } else {
    Ok "scanning works without a token; the System view's buttons ask for the registration token from whoever deployed it"
  }
  Open-VSCode
  Write-Host ""; Write-Host "Ready. In VS Code: trust the folder if asked, then open the Repository Auditor sidebar (shield icon)." -ForegroundColor Green
  exit 0
}

# ---------------------------------------------------------------- 5b. local services
Step "Starting both registries and five scanners"
foreach ($p in $Ports) {
  $c = New-Object Net.Sockets.TcpClient
  $inUse = $false
  try { $c.Connect("127.0.0.1", $p); $inUse = $true } catch { } finally { $c.Close() }   # refused = free
  if ($inUse) { Die "port $p is already in use: stop the earlier run first" }
}
$env:REGISTRY_TOKEN = -join ((1..24) | ForEach-Object { "{0:x}" -f (Get-Random -Maximum 16) })
$env:PYTHONDONTWRITEBYTECODE = "1"
$Logs = Join-Path $Root ".services"
New-Item -ItemType Directory -Path $Logs -Force | Out-Null
$procs = @()
function Start-Backend($name, $moduleArgs, $vars) {
  foreach ($k in $vars.Keys) { Set-Item "env:$k" $vars[$k] }
  $argList = @($Py.args) + @("-m") + $moduleArgs
  $p = Start-Process -FilePath $Py.exe -ArgumentList $argList -WorkingDirectory $Root -NoNewWindow -PassThru `
    -RedirectStandardOutput (Join-Path $Logs "$name.out.log") -RedirectStandardError (Join-Path $Logs "$name.err.log")
  foreach ($k in $vars.Keys) { Remove-Item "env:$k" }
  return $p
}

try {
  $procs += Start-Backend "registry-a" @("registry_service.app") @{ REGISTRY_NAME = "A"; PORT = "8701" }
  $procs += Start-Backend "registry-b" @("registry_service.app") @{ REGISTRY_NAME = "B"; PORT = "8702" }
  Start-Sleep -Seconds 1
  foreach ($s in "s1", "s2", "s3", "s4", "s5") { $procs += Start-Backend $s @("scanners.run", $s) @{} }
  $A = "http://127.0.0.1:8701"; $B = "http://127.0.0.1:8702"
  Write-Settings $A $B
  Write-Host "    checking every scanner end to end..."
  Python (Join-Path "deploy" "smoke_test.py") $A $B 2>&1 | Where-Object { $_ -match '^(ok|FAIL)|ALL|FAILED' } | ForEach-Object { "    $_" }
  Open-VSCode

  Write-Host ""
  Write-Host "Ready. VS Code is opening the sample project." -ForegroundColor Green
  Write-Host "  1. If VS Code asks, click 'Yes, I trust the authors' (the extension is disabled in Restricted Mode)."
  Write-Host "  2. Click the shield icon (Repository Auditor) in the left bar."
  Write-Host "  3. Try 'Audit repository (all scanners)', then 'System view' for the failover and crash scenarios."
  Write-Host "     Token for the System view: $env:REGISTRY_TOKEN" -ForegroundColor Cyan
  Write-Host "  Expected results for every case: demo-project\README.md   Service logs: .services\"
  Write-Host ""
  Write-Host "Press Ctrl+C here to stop the services."
  while ($true) {
    Start-Sleep -Seconds 2
    $dead = @($procs | Where-Object { $_.HasExited })
    if ($dead.Count -eq $procs.Count) { Note "all services have exited (see .services\)"; break }
  }
} finally {
  Write-Host ""; Write-Host "Stopping services..."
  foreach ($p in $procs) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
  Write-Host "Stopped."
}
