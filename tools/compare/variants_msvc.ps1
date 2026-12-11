# The three copies of an MSVC-built program the comparison scores, from
# ONE link (variants.sh does the same for ELF and MinGW's PE): the same
# .exe in each, beside a different PDB, in three folders (each tool finds
# the PDB by the name the .exe records, so the copies can't share one):
#
#   OUT\debug\prog.exe     + prog.pdb, the full PDB (the answer key)
#   OUT\normal\prog.exe    + prog.pdb, the public symbols only (names, no
#                            types: what /PDBSTRIPPED writes)
#   OUT\stripped\prog.exe  no PDB
#
# and OUT\prog.json (SHA-256s, the build command you give).
#
# Link with both PDBs:  link ... /DEBUG /PDBSTRIPPED:prog.public.pdb
#
#   powershell -ExecutionPolicy Bypass -File variants_msvc.ps1 -Exe build\prog.exe -Pdb build\prog.pdb -PublicPdb build\prog.public.pdb -Out D:\cmp\bins-msvc -Build "cl /O2 /Zi ..."
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$Pdb,
    [Parameter(Mandatory = $true)][string]$PublicPdb,
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$Build = ""
)
$ErrorActionPreference = "Stop"
$exeName = Split-Path -Leaf $Exe
$pdbName = Split-Path -Leaf $Pdb
# The PDB name the .exe records (its CodeView entry), which the copies
# must carry.
$bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $Exe))
$text = [System.Text.Encoding]::ASCII.GetString($bytes)
$i = $text.IndexOf("RSDS")
if ($i -ge 0) {
    $end = $text.IndexOf([char]0, $i + 24)
    $recorded = Split-Path -Leaf $text.Substring($i + 24, $end - $i - 24)
    if ($recorded -ne $pdbName) {
        Write-Host "the .exe records $recorded; the copies are named so"
        $pdbName = $recorded
    }
} else {
    throw "$Exe records no PDB (link with /DEBUG)"
}
$copies = [ordered]@{ debug = $Pdb; normal = $PublicPdb; stripped = $null }
$m = [ordered]@{ name = $exeName; build = $Build; variants = [ordered]@{} }
foreach ($v in $copies.Keys) {
    $d = Join-Path $Out $v
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    Copy-Item $Exe (Join-Path $d $exeName) -Force
    $entry = [ordered]@{ file = "$v\$exeName"; sha256 = (Get-FileHash (Join-Path $d $exeName) -Algorithm SHA256).Hash.ToLower() }
    if ($copies[$v]) {
        Copy-Item $copies[$v] (Join-Path $d $pdbName) -Force
        $entry.pdb = "$v\$pdbName"
        $entry.pdb_sha256 = (Get-FileHash (Join-Path $d $pdbName) -Algorithm SHA256).Hash.ToLower()
    }
    $m.variants[$v] = $entry
}
$json = $m | ConvertTo-Json -Depth 5
Set-Content -Path (Join-Path $Out "$exeName.json") -Value $json -Encoding UTF8
$json
