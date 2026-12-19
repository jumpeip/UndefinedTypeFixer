# Builds test\src\types.c and classes.cpp for x64 and x86, optimized and not, each with a PDB. Needs MSVC Build Tools.
param([string]$Vc = "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build")
$bins = Join-Path $PSScriptRoot 'bins'
foreach ($arch in 'x64', 'x86') {
    $bat = Join-Path $Vc $(if ($arch -eq 'x64') { 'vcvars64.bat' } else { 'vcvars32.bat' })
    foreach ($job in 'types.c O2', 'types.c Od', 'classes.cpp O2', 'virtual.cpp O2') {
        $file, $opt = $job -split ' '
        $src = Join-Path $PSScriptRoot "src\$file"
        $name = "$($file -replace '\..*')_${arch}_$opt"
        $dir = Join-Path $bins $name
        New-Item -ItemType Directory -Force $dir | Out-Null
        $cmd = "`"$bat`" >nul 2>&1 && cd /d `"$dir`" && cl /nologo /$opt /EHsc /std:c++17 /Zi /MT /Fe:$name.exe `"$src`" /link /DEBUG /INCREMENTAL:NO"
        cmd /c $cmd | Out-Null
        if (Test-Path "$dir\$name.exe") { "built $name" } else { "FAILED $name" }
    }
}
