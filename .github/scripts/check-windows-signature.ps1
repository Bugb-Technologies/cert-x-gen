# @comment -- "Exits 0 only when the file's Authenticode signature is Valid (it chains to a root Windows trusts and the file is unchanged since signing) and its signer is Bugb. Anything else, an unsigned file included, exits 1. bravos-cxg-release.yml runs this before a Windows binary reaches SHA256SUMS."
param([Parameter(Mandatory)][string]$File)
$ErrorActionPreference = 'Stop'
$s = Get-AuthenticodeSignature -LiteralPath $File
$subject = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '(no signer)' }
Write-Host "$(Split-Path $File -Leaf): $($s.Status) $subject"
if ($s.SignerCertificate) { Write-Host "  thumbprint $($s.SignerCertificate.Thumbprint), valid to $($s.SignerCertificate.NotAfter.ToString('u'))" }
Write-Host "  timestamped by: $(if ($s.TimeStamperCertificate) { $s.TimeStamperCertificate.Subject } else { '(none)' })"
if ($s.Status -ne 'Valid') { Write-Host "::error::$File is not validly signed: $($s.Status) $($s.StatusMessage)"; exit 1 }
if ($subject -notmatch '(^|,\s*)O="?BUGB TECHNOLOGIES PRIVATE LIMITED"?\s*(,|$)') { Write-Host "::error::$File is signed, but not by Bugb: $subject"; exit 1 }
exit 0
