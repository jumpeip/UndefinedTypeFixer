# Builds test\src\types.c and classes.cpp with clang-cl for x64 and x86, -O2, each with a PDB (lld-link).
# Needs the MSVC Build Tools (headers and libraries) and LLVM: -Llvm <folder with clang-cl.exe> (or the LLVM environment variable).
param([string]$Llvm = $(if ($env:LLVM) { $env:LLVM } else { "C:\Program Files\LLVM\bin" }), [string]$Vc = "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build")
$bins = Join-Path $PSScriptRoot 'bins'
foreach ($arch in 'x64', 'x86') {
    $bat = Join-Path $Vc $(if ($arch -eq 'x64') { 'vcvars64.bat' } else { 'vcvars32.bat' })
    $m = if ($arch -eq 'x64') { '-m64' } else { '-m32' }
    foreach ($file in 'types.c', 'classes.cpp') {
        $src = Join-Path $PSScriptRoot "src\$file"
        $name = "clang_$($file -replace '\..*')_${arch}_O2"
        $dir = Join-Path $bins $name
        New-Item -ItemType Directory -Force $dir | Out-Null
        $std = if ($file -like "*.cpp") { "/std:c++17" } else { "" }
        $cmd = "`"$bat`" >nul 2>&1 && cd /d `"$dir`" && `"$Llvm\clang-cl.exe`" $m /nologo /O2 /EHsc $std /Zi /MT -fuse-ld=lld /Fe:$name.exe `"$src`" /link /DEBUG /INCREMENTAL:NO"
        cmd /c $cmd 2>&1 | Select-Object -Last 3
        if (Test-Path "$dir\$name.exe") { "built $name" } else { "FAILED $name" }
    }
}
