# Run DumpGhidra.java on every binary in a folder (headless Ghidra), for
# the comparison with IDA and Ghidra (tools/compare/README.md).
#
#   powershell -ExecutionPolicy Bypass -File run_ghidra.ps1 -Ghidra C:\ghidra_11.4_PUBLIC -In D:\cmp\bins -Out D:\cmp\ghidra
#
# A throwaway Ghidra project per binary (deleted after), a log and a dump
# in -Out; binaries already dumped (a .ghidra.jsonl ending with its
# "done" line) are skipped, so it can be run again after a stop.
# -Timeout: seconds the decompiler may spend on one function (default 120).
param(
    [Parameter(Mandatory = $true)][string]$Ghidra,
    [Parameter(Mandatory = $true)][string]$In,
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$Filter = "*",
    [int]$Timeout = 120
)
$ErrorActionPreference = "Stop"
$headless = Join-Path $Ghidra "support\analyzeHeadless.bat"
if (-not (Test-Path $headless)) { throw "no $headless" }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
# (Absolute paths: Ghidra refuses a project path with `..` in it.)
$Out = (Resolve-Path $Out).Path
$In = (Resolve-Path $In).Path
$proj = Join-Path $Out "projects"
New-Item -ItemType Directory -Force -Path $proj | Out-Null
# (Subfolders too: MSVC's copies are debug\, normal\, stripped\, each
# with its own PDB; their dumps are named debug-prog.exe and so on.)
$root = (Resolve-Path $In).Path.TrimEnd('\')
$bins = Get-ChildItem -Path $In -File -Recurse -Filter $Filter | Where-Object { $_.Extension -notin ".json", ".txt", ".md", ".i64", ".idb", ".id0", ".id1", ".id2", ".nam", ".til", ".log", ".pdb", ".jsonl", ".h", ".ps1", ".py" }
foreach ($b in $bins) {
    $name = $b.FullName.Substring($root.Length + 1) -replace '[\\/]', '-'
    $jsonl = Join-Path $Out "$name.ghidra.jsonl"
    if ((Test-Path $jsonl) -and ((Get-Content $jsonl -Tail 1) -match '"kind":"done"')) {
        Write-Host "$name`: done already"
        continue
    }
    $log = Join-Path $Out "$name.ghidra.log"
    $start = Get-Date
    Write-Host "$name`: Ghidra..."
    # (No input: analyzeHeadless.bat waits for a key after an error.)
    $null | & $headless $proj "cmp_$($name -replace '[^A-Za-z0-9_]', '_')" -import $b.FullName -overwrite `
        -scriptPath $PSScriptRoot -postScript DumpGhidra.java $jsonl $Timeout `
        -deleteProject -log $log *> (Join-Path $Out "$name.ghidra.out.txt")
    $secs = [int]((Get-Date) - $start).TotalSeconds
    if ((Test-Path $jsonl) -and ((Get-Content $jsonl -Tail 1) -match '"kind":"done"')) {
        Write-Host "$name`: ok ($secs s)"
    } else {
        Write-Host "$name`: FAILED ($secs s): see $log"
    }
}
