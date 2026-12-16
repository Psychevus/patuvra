<#
.SYNOPSIS
  Rebuild the server's backups from a vault recovery package (or a Telegram Desktop export) on Windows,
  or check that your vault key opens a key-check file. Works in Windows PowerShell 5.1 and PowerShell 7.

.DESCRIPTION
  Needs, once:  winget install FiloSottile.age restic.restic Python.Python.3.12
  (age 1.3.0 or newer for post-quantum keys). Your private key stays where it is: this script passes
  its path to age and never reads, copies or prints it.

.EXAMPLE
  .\Restore-Vault.ps1 -Key C:\keys\vault.key -KeyCheck .\vault-key-check-20261203-120000.age
  Decrypts the key-check file and shows the confirmation code to send back.

.EXAMPLE
  .\Restore-Vault.ps1 -Key C:\keys\vault.key -Signer SHA256:abc...
  Verifies SHA256SUMS, rebuilds the restic repository into .\restore, runs restic check --read-data,
  and prints the PVPROOF1 line that proves it. -Signer is the manifest signer you wrote down (README.txt,
  Bridge > Recovery, the recovery kit's RECOVERY.md): a manifest signed by another key is refused.
  Lost it? -AnySigner takes any signed manifest and prints its signer first: compare it before you trust it.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Key,
  [string]$KeyCheck,
  [string]$Folder = (Join-Path $PSScriptRoot "vault"),
  [string]$Out = (Join-Path (Get-Location) "restore"),
  [string]$Signer,
  [switch]$AnySigner,
  [switch]$NoCheck
)
$ErrorActionPreference = "Stop"

function Fail([string]$msg) { Write-Host "ERROR: $msg" -ForegroundColor Red; exit 1 }
function Need([string]$name, [string]$hint) {
  $c = Get-Command $name -ErrorAction SilentlyContinue
  if (-not $c) { Fail "$name is not installed. $hint" }
  return $c.Source
}

if (-not (Test-Path -LiteralPath $Key -PathType Leaf)) { Fail "key file not found: $Key" }
if (-not $KeyCheck -and -not $Signer -and -not $AnySigner) {
  Fail "pass -Signer SHA256:... (the manifest signer in README.txt, Bridge > Recovery or your recovery kit), or -AnySigner to see which key signed"
}
if ($Signer -and $AnySigner) { Fail "-Signer and -AnySigner exclude each other" }
$age = Need "age" "Install it with: winget install FiloSottile.age (then open a new PowerShell window)"
$ver = (& $age --version | Out-String).Trim()
$m = [regex]::Match($ver, '(\d+)\.(\d+)\.(\d+)')
if ($m.Success) {
  $v = [version]("{0}.{1}.{2}" -f $m.Groups[1].Value, $m.Groups[2].Value, $m.Groups[3].Value)
  if ($v -lt [version]"1.3.0") { Fail "age $v cannot open post-quantum vaults: run winget upgrade FiloSottile.age (1.3.0 or newer)" }
}
Write-Host "age $ver"

if ($KeyCheck) {
  if (-not (Test-Path -LiteralPath $KeyCheck -PathType Leaf)) { Fail "key-check file not found: $KeyCheck" }
  $text = & $age -d -i $Key $KeyCheck
  if ($LASTEXITCODE -ne 0) { Fail "this key does not open the key-check file (wrong key, or the file is damaged)" }
  Write-Host ""
  $text | ForEach-Object { Write-Host $_ }
  Write-Host ""
  Write-Host "Your key works. Send back only the confirmation code above." -ForegroundColor Green
  exit 0
}

# 1. the package is complete and unmodified
$sums = Join-Path $PSScriptRoot "SHA256SUMS"
if (Test-Path -LiteralPath $sums) {
  $bad = 0; $n = 0
  foreach ($line in Get-Content -LiteralPath $sums) {
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { continue }
    $want = $Matches[1]; $rel = $Matches[2]; $n++
    $f = Join-Path $PSScriptRoot ($rel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $f)) { Write-Host "missing: $rel" -ForegroundColor Red; $bad++; continue }
    $have = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLowerInvariant()
    if ($have -ne $want) { Write-Host "damaged: $rel" -ForegroundColor Red; $bad++ }
  }
  if ($bad -gt 0) { Fail "$bad of $n files are missing or damaged: download the package again" }
  Write-Host "package: $n files match SHA256SUMS"
}

# 2. the tools
$py = Get-Command "py" -ErrorAction SilentlyContinue; $pyArgs = @("-3")
if (-not $py) { $py = Get-Command "python" -ErrorAction SilentlyContinue; $pyArgs = @() }
if (-not $py) { $py = Get-Command "python3" -ErrorAction SilentlyContinue; $pyArgs = @() }   # PowerShell on Linux/macOS
if (-not $py) { Fail "Python 3 is not installed. Install it with: winget install Python.Python.3.12" }
if (-not $NoCheck) { $null = Need "restic" "Install it with: winget install restic.restic (or pass -NoCheck)" }
if (Test-Path -LiteralPath $Out) {
  if (Get-ChildItem -LiteralPath $Out -Force | Select-Object -First 1) { Fail "$Out is not empty: choose another -Out folder" }
}

# 3. rebuild, verify every byte, and print the proof
$tool = Join-Path $PSScriptRoot "vault_restore.py"
$cmd = @($pyArgs + @($tool, "folder", $Folder, "--identity", $Key, "--out", $Out))
if (-not $NoCheck) { $cmd += "--check" }
if ($Signer) { $cmd += @("--signer", $Signer) } else { $cmd += "--any-signer" }
$env:AGE = $age
& $py.Source @cmd
if ($LASTEXITCODE -ne 0) { Fail "the restore did not complete (see above). Nothing on the server was changed." }
Write-Host ""
Write-Host "Restored into $Out. Send back the PVPROOF1 line above (it reveals nothing secret)." -ForegroundColor Green
Write-Host "Browse the backups:  restic -r `"$Out\repo`" --password-file `"$Out\kit\keys\restic.pass`" snapshots"
