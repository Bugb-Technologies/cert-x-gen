# @comment -- "Signs one Windows .exe with Bugb's code signing certificate, which stays with SSL.com: CodeSignTool sends only the file's hash. bravos-cxg-release.yml runs this for bravos-cxg-windows-amd64.exe on a release tag. The four ES_ values come from the windows-signing environment, are set only on the step that runs this, and are never printed."
param([Parameter(Mandatory)][string]$File)
$ErrorActionPreference = 'Stop'
$missing = @('ES_USERNAME', 'ES_PASSWORD', 'ES_CREDENTIAL_ID', 'ES_TOTP_SECRET', 'CODE_SIGN_TOOL') |
  Where-Object { -not [Environment]::GetEnvironmentVariable($_) }
if ($missing) {
  Write-Host "::error::not set: $($missing -join ', '). A release tag signs with the secrets of the windows-signing environment; see the release workflow's header."
  exit 1
}
$path = (Resolve-Path -LiteralPath $File).Path
$name = Split-Path $path -Leaf
$jar = (Get-ChildItem "$env:CODE_SIGN_TOOL\jar\code_sign_tool-*.jar" | Select-Object -First 1).FullName
$java = (Get-ChildItem "$env:CODE_SIGN_TOOL\jdk*\bin\java.exe" | Select-Object -First 1).FullName
if (-not $jar -or -not $java) { Write-Host "::error::CodeSignTool in $env:CODE_SIGN_TOOL has no jar or no java"; exit 1 }
Push-Location $env:CODE_SIGN_TOOL   # it reads conf\ from the folder it runs in
try {
  # A one-time code works once, so a retry inside the same 30 seconds is refused; wait for the next code.
  foreach ($try in 1..3) {
    $said = & $java -jar $jar sign "-username=$env:ES_USERNAME" "-password=$env:ES_PASSWORD" "-credential_id=$env:ES_CREDENTIAL_ID" "-totp_secret=$env:ES_TOTP_SECRET" "-input_file_path=$path" '-override' 2>&1 | Out-String
    # The tool exits 0 on some failures, so the file is asked and not the tool.
    if ((Get-AuthenticodeSignature -LiteralPath $path).Status -eq 'Valid') { Write-Host "signed $name"; exit 0 }
    # Its reason, with the four values taken out, so a refused login can be told from an old one-time code secret.
    foreach ($n in 'ES_USERNAME', 'ES_PASSWORD', 'ES_CREDENTIAL_ID', 'ES_TOTP_SECRET') { $said = $said.Replace([Environment]::GetEnvironmentVariable($n), "<$n>") }
    $why = ($said -split '\r?\n' | Where-Object { $_ -match 'error|malware|otp|invalid|denied|disabled' } | Select-Object -First 5) -join ' | '
    Write-Host "not signed yet (try $try): $why"
    if ($try -lt 3) { Start-Sleep -Seconds 31 }
  }
} finally {
  Pop-Location
}
Write-Host "::error::could not sign $name"
exit 1
