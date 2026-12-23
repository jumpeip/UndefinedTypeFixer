# Headless run of the extension in a throwaway Ghidra profile (your own one is not touched).
# Every tag has its own folder below test\work, so runs with different tags can go in parallel.
# usage: run_test.ps1 -Exe <file> -Tag <name> [-Mode fix|base|truth] [-Fallback]
#   -Also <folder> = another installed extension to run with, for example FlirtAnalyzer for Delphi programs
#   -Option 'Name=value' = another analysis option, for example 'Create Address Tables=false'
#   quick = apply the extension to the project a -Mode base run left behind (result is tagged fix)
#   fix = extension on, no PDB   base = extension off, no PDB   truth = extension off, PDB on
param([string]$Exe, [string]$Tag, [ValidateSet('fix', 'base', 'truth', 'quick')][string]$Mode = 'fix', [switch]$Fallback, [switch]$NoParamId, [switch]$Retype, [string]$Also, [string[]]$Option,
      [string]$Ghidra = $env:GHIDRA_INSTALL_DIR)
$ErrorActionPreference = 'Continue'
if (-not $Ghidra) { throw "Set -Ghidra or GHIDRA_INSTALL_DIR" }
$root = Split-Path -Parent $PSScriptRoot
$quick = $Mode -eq 'quick'; if ($quick) { $Mode = 'fix' }
$work = Join-Path $root "test\work\$Tag.$Mode"
$Exe = (Resolve-Path $Exe).Path
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
$tmp = Join-Path $work 'tmp'; $proj = Join-Path $work 'proj'; $S = Join-Path $work 'scripts'
New-Item -ItemType Directory -Force $tmp, $proj, $S | Out-Null
$env:TMP = $tmp; $env:TEMP = $tmp
$env:APPDATA = Join-Path $work 'appdata\Roaming'; $env:LOCALAPPDATA = Join-Path $work 'appdata\Local'
$ext = Join-Path $env:APPDATA "ghidra\$(Split-Path -Leaf $Ghidra)\Extensions"
New-Item -ItemType Directory -Force $ext | Out-Null
$zip = Get-ChildItem (Join-Path $root 'dist\*.zip') | Sort-Object LastWriteTime | Select-Object -Last 1
Expand-Archive $zip.FullName -DestinationPath $ext -Force
if ($Also) { Copy-Item -Recurse $Also $ext }
Copy-Item (Join-Path $root 'test\scripts\*.java') $S
Set-Location $work
$log = Join-Path $work 'run.log'; $dump = Join-Path $work 'dump.tsv'
$opt = @("pdb:$(($Mode -eq 'truth').ToString().ToLower())", "fixer:$(($Mode -eq 'fix').ToString().ToLower())")
if ($Mode -eq 'fix') { $opt += "report:$(Join-Path $work 'report.tsv')" }
if ($NoParamId) { $opt += 'paramid:false' }
if ($Fallback) { $opt += 'fallback:true' }
foreach ($o in $Option) { $opt += "opt:$o" }
$sw = [Diagnostics.Stopwatch]::StartNew()
$H = Join-Path $Ghidra 'support\analyzeHeadless.bat'
if ($quick) {
    Copy-Item -Recurse (Join-Path $root "test\work\$Tag.base\proj\*") $proj
    & $H $proj $Tag -process -noanalysis -readOnly -scriptPath $S -postScript UndefTestFix.java "report:$(Join-Path $work 'report.tsv')" "fallback:$Fallback" "twice" $(if ($Retype) { 'retype' } else { 'default' }) `
        -postScript UndefTestDump.java "out:$dump" 2>&1 | Out-File $log -Encoding utf8
} else {
    [string[]]$keep = if ($Mode -eq 'base') { @() } else { @('-deleteProject') }
    & $H $proj $Tag -import $Exe @keep -scriptPath $S `
        -preScript UndefTestOptions.java @opt -postScript UndefTestDump.java "out:$dump" 2>&1 | Out-File $log -Encoding utf8
}
"[$Tag.$Mode] $([int]$sw.Elapsed.TotalSeconds)s"
Select-String $log -Pattern 'Undefined Type Fixer|Undefined types|UndefTest|ERROR|Exception' | Select-Object -First 15 | ForEach-Object { $_.Line.Trim() }
