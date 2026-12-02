# sign-drivers.ps1 - regenerate and sign the rebuilt driver catalogs.
#
# The bundled zte-usbser / zte-winusb packages are rebuilt from scratch, so they
# cannot keep a vendor signature. Their .cat is generated from the inf with
# New-FileCatalog and signed with the local "CN=ZLT S20 tools" certificate,
# which must already be trusted in Root + TrustedPublisher (LocalMachine).
# Run elevated: signing uses the LocalMachine key and pnputil needs admin.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\sign-drivers.ps1
#   powershell ... -File tools\sign-drivers.ps1 -Install   # also update devices

param([switch]$Install)

$ErrorActionPreference = "Stop"
$drivers = Join-Path $PSScriptRoot "..\drivers"
$pairs = @(
    @{ dir = "zte-usbser"; inf = "zte_usbser" },
    @{ dir = "zte-winusb"; inf = "zte_winusb" }
)

$cert = Get-ChildItem Cert:\LocalMachine\My |
    Where-Object { $_.Subject -eq "CN=ZLT S20 tools" -and $_.HasPrivateKey } |
    Select-Object -First 1
if (-not $cert) { throw "no CN=ZLT S20 tools certificate with a private key" }

foreach ($p in $pairs) {
    $dir = Join-Path $drivers $p.dir
    $cat = Join-Path $dir ($p.inf + ".cat")
    # Catalog only the package payload, never the .cat itself: a catalog that
    # hashes its own file fails validation as soon as it is replaced.
    $stage = Join-Path $env:TEMP ("zlt-cat-" + $p.dir)
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Path $stage | Out-Null
    Get-ChildItem $dir -File | Where-Object { $_.Extension -ne ".cat" } |
        Copy-Item -Destination $stage
    $tmp = Join-Path $env:TEMP ($p.inf + ".cat")
    if (Test-Path $tmp) { Remove-Item $tmp -Force }
    New-FileCatalog -Path $stage -CatalogFilePath $tmp | Out-Null
    $sig = Set-AuthenticodeSignature -FilePath $tmp -Certificate $cert -HashAlgorithm SHA256
    "$($p.inf).cat : $($sig.Status)"
    if ($sig.Status -ne "Valid") { throw "signing $cat failed: $($sig.Status)" }
    $check = Test-FileCatalog -CatalogFilePath $tmp -Path $stage -Detailed
    if ($check.Status -ne "Valid") { throw "catalog $tmp does not match: $($check.Status)" }
    Move-Item -Force $tmp $cat
    Remove-Item $stage -Recurse -Force
}

if ($Install) {
    $inf = Join-Path $drivers "zte-usbser\zte_usbser.inf"
    pnputil /add-driver $inf /install
    pnputil /scan-devices
}
