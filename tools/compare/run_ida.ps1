# Run dump_ida.py on every binary in a folder (headless IDA), for the
# comparison with IDA and Ghidra (tools/compare/README.md).
#
#   powershell -ExecutionPolicy Bypass -File run_ida.ps1 -Ida "C:\Program Files\IDA Professional 9.1\idat.exe" -In D:\cmp\bins -Out D:\cmp\ida
#
# One IDA database (.i64), log and dump per binary in -Out; binaries
# already dumped (a .ida.jsonl ending with its "done" line) are skipped,
# so it can be run again after a stop (-Force: dump them all again).
#
# Two things the copies must keep from IDA, which this script sees to:
# - The PDB a Windows binary names, where it was built: IDA loads it from
#   there first, so every copy got the full PDB (2026-11-06). Each copy's
#   own folder is what it should get (debug\ the full PDB, normal\ the
#   public one, stripped\ none), so the PDB at the recorded path is
#   renamed for the run and put back after (-KeepBuildPdb: not).
# - Lumina, Hex-Rays' server of names and prototypes: switch off its
#   automatic use in IDA (Options, General, Lumina); the setting is
#   IDA's own, so it holds for idat.exe too. Each run's log is checked
#   and the script stops when Lumina gave a function anything
#   (-AllowLumina: it only says so).
param(
    [Parameter(Mandatory = $true)][string]$Ida,
    [Parameter(Mandatory = $true)][string]$In,
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$Filter = "*",
    [switch]$Force,
    [switch]$KeepBuildPdb,
    [switch]$AllowLumina
)
$ErrorActionPreference = "Stop"

# The PDB path a PE binary records (its CodeView `RSDS` entry), or $null.
function Get-PdbPath([string]$path) {
    $b = [System.IO.File]::ReadAllBytes($path)
    if ($b.Length -lt 0x40 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return $null }
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ($b[$pe] -ne 0x50 -or $b[$pe + 1] -ne 0x45) { return $null }
    $nsec = [BitConverter]::ToUInt16($b, $pe + 6)
    $optsize = [BitConverter]::ToUInt16($b, $pe + 20)
    $opt = $pe + 24
    $magic = [BitConverter]::ToUInt16($b, $opt)
    $dirs = if ($magic -eq 0x20B) { $opt + 112 } else { $opt + 96 }
    $dbgRva = [BitConverter]::ToUInt32($b, $dirs + 6 * 8)
    $dbgSize = [BitConverter]::ToUInt32($b, $dirs + 6 * 8 + 4)
    if ($dbgRva -eq 0) { return $null }
    $sec = $opt + $optsize
    $off = $null
    for ($i = 0; $i -lt $nsec; $i++) {
        $s = $sec + 40 * $i
        $va = [BitConverter]::ToUInt32($b, $s + 12)
        $vsize = [BitConverter]::ToUInt32($b, $s + 8)
        $raw = [BitConverter]::ToUInt32($b, $s + 20)
        if ($dbgRva -ge $va -and $dbgRva -lt $va + [Math]::Max($vsize, 1)) { $off = $raw + ($dbgRva - $va) }
    }
    if ($null -eq $off) { return $null }
    for ($e = $off; $e -lt $off + $dbgSize; $e += 28) {
        if ([BitConverter]::ToUInt32($b, $e + 12) -ne 2) { continue }
        $at = [BitConverter]::ToUInt32($b, $e + 24)
        if ([System.Text.Encoding]::ASCII.GetString($b, $at, 4) -ne "RSDS") { continue }
        $end = $at + 24
        while ($end -lt $b.Length -and $b[$end] -ne 0) { $end++ }
        return [System.Text.Encoding]::UTF8.GetString($b, $at + 24, $end - $at - 24)
    }
    return $null
}
$script = Join-Path $PSScriptRoot "dump_ida.py"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
# (Absolute paths: Ghidra refuses a project path with `..` in it.)
$Out = (Resolve-Path $Out).Path
$In = (Resolve-Path $In).Path
# (Subfolders too: MSVC's copies are debug\, normal\, stripped\, each
# with its own PDB; their dumps are named debug-prog.exe and so on.)
$root = (Resolve-Path $In).Path.TrimEnd('\')
$bins = Get-ChildItem -Path $In -File -Recurse -Filter $Filter | Where-Object { $_.Extension -notin ".json", ".txt", ".md", ".i64", ".idb", ".id0", ".id1", ".id2", ".nam", ".til", ".log", ".pdb", ".jsonl", ".h", ".ps1", ".py" }
foreach ($b in $bins) {
    $name = $b.FullName.Substring($root.Length + 1) -replace '[\\/]', '-'
    $jsonl = Join-Path $Out "$name.ida.jsonl"
    if (-not $Force -and (Test-Path $jsonl) -and ((Get-Content $jsonl -Tail 1) -match '"kind": "done"')) {
        Write-Host "$name`: done already"
        continue
    }
    if (Test-Path $jsonl) { Remove-Item $jsonl }
    # The PDB recorded in the binary, out of IDA's way when it isn't the
    # one in the copy's own folder.
    $hidden = $null
    $pdb = Get-PdbPath $b.FullName
    if (-not $KeepBuildPdb -and $pdb -and (Test-Path -LiteralPath $pdb)) {
        $pdbDir = (Split-Path -Parent (Resolve-Path -LiteralPath $pdb).Path).TrimEnd('\')
        if ($pdbDir -ne $b.DirectoryName.TrimEnd('\')) {
            $hidden = "$pdb.hidden-by-run_ida"
            Rename-Item -LiteralPath $pdb -NewName (Split-Path -Leaf $hidden)
            Write-Host "$name`: hid $pdb for the run"
        }
    }
    $db = Join-Path $Out "$name.i64"
    $log = Join-Path $Out "$name.ida.log"
    if (Test-Path $db) { Remove-Item $db }
    $start = Get-Date
    Write-Host "$name`: IDA..."
    # -A: no dialogs; -o: where the database goes; -S: the script and its
    # argument (quoted for IDA's own parsing).
    try {
        $p = Start-Process -FilePath $Ida -Wait -PassThru -NoNewWindow -ArgumentList @(
            "-A", "-L`"$log`"", "-o`"$db`"", "-S`"\`"$script\`" \`"$jsonl\`"`"", "`"$($b.FullName)`"")
    } finally {
        if ($hidden) { Rename-Item -LiteralPath $hidden -NewName (Split-Path -Leaf $pdb) }
    }
    $secs = [int]((Get-Date) - $start).TotalSeconds
    # What the log says IDA used: the PDB, and Lumina.
    $text = if (Test-Path $log) { Get-Content $log -Raw } else { "" }
    foreach ($m in [regex]::Matches($text, 'PDB: loading (.+)')) { Write-Host "$name`: PDB $($m.Groups[1].Value.Trim())" }
    $lum = 0
    foreach ($m in [regex]::Matches($text, 'lumina: applied metadata to (\d+)')) { $lum += [int]$m.Groups[1].Value }
    if ($lum -gt 0) {
        $msg = "$name`: Lumina gave $lum functions names or types: switch off its automatic use in IDA (Options, General, Lumina) and run again with -Force"
        if ($AllowLumina) { Write-Host $msg } else { throw $msg }
    }
    if ((Test-Path $jsonl) -and ((Get-Content $jsonl -Tail 1) -match '"kind": "done"')) {
        Write-Host "$name`: ok ($secs s)"
    } else {
        Write-Host "$name`: FAILED (exit $($p.ExitCode), $secs s): see $log and $jsonl.error.txt"
    }
}
