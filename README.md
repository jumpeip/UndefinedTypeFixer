# UndefinedTypeFixer

Ghidra 12.2 extension. After every other analyzer has finished, it decompiles each function, follows
values through the p-code within and between functions, and replaces `undefined` types with the
types it can infer: parameters, returns, local variables, stack frame variables and globals. Pointers
that are accessed at fixed offsets get a new structure. In C++ programs (Microsoft, GCC, Clang) it also
recovers classes from RTTI, so `RecoverClassesFromRTTIScript.java` is not needed, and in Microsoft programs it
recognizes `std::string` and `std::vector`.

## Install

Download the zip from [Releases](https://github.com/jumpeip/UndefinedTypeFixer/releases), then in Ghidra 12.2:
File > Install Extensions > `+` > the zip, and restart.

To build it yourself, run `gradle` with `GHIDRA_INSTALL_DIR` set to your Ghidra folder. The zip ends up in `dist/`.

## Use

- **Auto analysis:** "Undefined Type Fixer" is on by default and runs last.
- **Program already analyzed:** Analysis > One Shot > Undefined Type Fixer.
- **Preview or selection only:** Script Manager > `FixUndefinedTypes.java`. "Preview" lists the changes
  without making them.

Set "Report file" in the options to get one line per change with its reason, and one for everything
that stayed undefined.

## How a type is found

1. Each function is decompiled. Undefined values that flow into each other are grouped.
2. Evidence is collected per group, parameter, return and global: types on the other side of a call,
   assignment or comparison, strings and data whose address is passed, use as an address, float
   registers, constants, and how many bytes of a result callers read. Where the decompiler keeps the
   results of several calls in one variable, each result is a value of its own.
3. Evidence spreads over the whole call graph and loses strength at every step. Contradictions
   leave the value undefined. What one caller passes is never used to type another caller.
4. Signatures and globals are committed, affected functions are decompiled again (3 rounds at most),
   structures are created, and local variables follow.

A function that only jumps to an imported function, and that Ghidra did not make a thunk of it (seen with
the C runtime functions of MinGW programs), is made one, so that the declaration of the imported function applies.

Types you set are never changed, nor are properly defined types from other analyzers. A vague type from
another analyzer (`longlong`, `void *`, `longlong *`) is replaced only when the value is known to be an
object of an RTTI class or a std type; the option "Replace vague types set by other analyzers with
structures" extends that to all structures.

## Structures

Every pointer's accesses (offset, size, type) are collected, and pointers that must lead to the same
kind of object are merged: across calls, returns, globals, and through fields. A caller's object is only
merged with a parameter if the called function itself uses it as a record, so `memcpy` or `free` do not
mix unrelated objects. Structures are named `rec_<address of the first function using it>` in the
category `/UndefinedTypeFixer`; rename or edit them like any other.

## C++ classes

For every class with a virtual function table. Microsoft programs (x86, x64) need Ghidra's RTTI analyzer, which
is on by default. GCC and Clang programs (Itanium C++ ABI) are read directly and need no symbols.

- The class structure is filled in: typed table pointers (also those of further base classes), inherited
  members, members found from use. The description lists the base classes. Virtual bases are placed with the
  help of the table that holds their offsets.
- `<class>_vftable` structures hold the virtual functions as typed function pointers, so virtual calls
  decompile as `(*this->vftable->vfunc_1)(...)`.
- Unnamed virtual functions, constructors, destructors (also `scalar_deleting_destructor`,
  `vector_deleting_destructor`, `deleting_destructor`) and `clone` functions move into the class as
  `__thiscall` methods. Functions that already have a name keep it. Other functions taking the object get a
  typed parameter, but are not moved: nothing proves that they are methods.
- Code that only a table refers to, or that stores one, becomes a function if no analyzer had found it.
- Function ID often takes a small constructor for the same one of another class. The table it stores tells
  which class is right, and the name is corrected.
- Constructors and destructors get a bookmark, and a comment marks places where one was inlined.
- Local pointers to objects constructed in place get the class type.

`std::string`, `std::wstring` and `std::vector<T>` are recognized, also as members, by how they are used: the
capacity check against 15 or 7, and the arithmetic between begin, end and capacity.

### Compared with RecoverClassesFromRTTIScript

The script's features are covered by this extension's own code, not by running the script: on the test programs
that made results worse, because it replaces recognized members (`std::string`, `double`) and parameters with
placeholders. Not covered: printing class definitions and drawing hierarchy graphs, which the script has off by
default. If you did run the script first, its structures are kept and used.

## Windows thread and process blocks (FS, GS)

In Windows user mode programs `FS_OFFSET` (x86) and `GS_OFFSET` (x64) become `TEB *`, so that code reading the PEB
decompiles as `unaff_FS_OFFSET->ProcessEnvironmentBlock->Ldr->InMemoryOrderModuleList`. Ghidra's own TEB analyzer
only runs on programs built by Visual Studio or Clang, not on those of Delphi, MinGW or Go, nor on shellcode. Where it did run,
its `void *` to the PEB gets a type. Raw binaries are included if imported with a Windows (or Borland) compiler.
Kernel drivers and Linux programs are left alone, and so are functions that use FS or GS with a variable
offset, as Go does to find its own data.

The types are also there as archives, for use without the analyzer: `data/typeinfo/win32/windows_teb_32.gdt` and
`windows_teb_64.gdt` (Data Type Manager > Open File Archive). The layout is that of Windows 10 and 11. The memory and
initialization order lists of modules lead into the middle of an entry, so they have structures of their own:
`LDR_ENTRY_FROM_MEMORY_ORDER` and `LDR_ENTRY_FROM_INIT_ORDER`.

## Delphi

Functions of the units System and SysUtils that have a name get the types of their declaration: `AnsiString`, `WideString`,
`PAnsiChar` and so on, which then spread to the code using them. The names have to come from elsewhere, for example from FLIRT
signatures ([FlirtAnalyzer](https://github.com/jumpeip/FlirtAnalyzer)) or Function ID. A declaration is only used if the number and
sizes of the parameters agree. Types you set are kept. Since Delphi 2009 `string` is `UnicodeString`, and some functions exist
with the same code for both kinds of string; those are left alone, because signatures cannot tell which one it is. Where Function ID names several candidates
(`FID_conflict:`), only what all their declarations have in common is used, and the name is not changed.

The header of a string constant tells whether it is an `AnsiString` or a `UnicodeString`. A parameter that
gets such constants takes that type, even if another analyzer had made it an integer, a handle or `void *`.

## Vector registers

Values in SSE registers that only integer vector instructions (`MOVDQA`, `LDDQU`, `PCMPEQB`, ...) work on become `__m128i`, or
`byte[16]` if single bytes are used as well. Floating point vectors stay undefined, and so do values that are only moved by
`MOVUPS` or `MOVAPS`, which compilers use for any kind of data. Ghidra lets `LDDQU` read the register it loads, which made that register look
like a parameter; it is now ignored as one, but the decompiled code still shows it as an argument.

## Parameters that are none

`push ecx` at the start of an x86 function often only makes room for a local variable, but is taken for a parameter in ECX.
Such parameters are removed. The other way round, when a called function turns out to take its object in ECX, the
signature this extension gave to the caller is worked out again.

## Options

| Option | Default | |
|---|---|---|
| Minimum confidence (percent) | 30 | 60 and up keeps mostly typed pointers, floats and named types |
| Maximum rounds | 3 | |
| Decompiler timeout (sec) | 60 | per function |
| Fix parameters and returns | on | functions without a signature get the decompiler's parameter list |
| Fix undefined types in user-defined signatures | on | |
| Set void returns | on | only if nothing is returned and no caller reads a result |
| Fix local variables / stack frame variables / global variables | on | |
| Create structures | on | |
| Recover classes from RTTI | on | Microsoft, GCC and Clang |
| Bookmark constructors and destructors | on | and comments where they were inlined |
| Recognize std::string and std::vector | on | Microsoft only |
| Replace vague types set by other analyzers with structures | off | also covers `longlong`, `void *` etc. that Decompiler Parameter ID had set |
| Type the Windows thread block (FS, GS) | on | |
| Declare Delphi library functions | on | needs names |
| Use integers when nothing is known | off | removes more undefined types, by guessing |
| Report file | | |

## Accuracy

Binaries were analyzed without their PDB, then compared with it. Only parameters and returns that the
decompiler showed as undefined before are counted.

| | right type | new structure | pointer, other or vague target | wrong | still undefined |
|---|---|---|---|---|---|
| x64 C + static CRT | 52% | 16% | 15% | 4% | 12% |
| x86 C + static CRT | 40% | 6% | 7% | 5% | 41% |
| x64 C++ application | 41% | 24% | 23% | 5% | 7% |
| x64 C, Decompiler Parameter ID off | 49% | 18% | 13% | 11% | 10% |
| x86 C, Decompiler Parameter ID off | 44% | 5% | 12% | 8% | 31% |
| x64 C++ classes sample | 43% | 14% | 16% | 6% | 22% |
| x86 C++ classes sample | 40% | 6% | 9% | 5% | 39% |

The x64 rows other than the first were measured with earlier versions; the one with Decompiler Parameter ID off
before class recovery was added.

Recovered methods (constructors, destructors, virtual functions) against the PDB, or for the GCC programs, which
were stripped first, against their original symbols:

| | in the right class | constructor and destructor mixed up |
|---|---|---|
| classes sample, x64 / x86 | 70 of 70 / 76 of 77 | none |
| virtual inheritance sample, x64 / x86 | 60 of 60 / 68 of 68 | none |
| x64 C++ application | 63 of 70 | none |
| GCC 8.5, Ghidra's `sleigh`, x64 | 661 of 661 | 2 |
| GCC 8.5, Ghidra's `decompile`, x64 | 3355 of 3361 | 7 |

In the two GCC programs 599 and 3279 functions were found that only a virtual function table led to. Of the
constructors that the symbols show for classes with a table, 41 of 47 and 163 of 202 were recognized.

"New structure" means the PDB has a structure there too. Where one created structure is used in several
places, 79% to 97% of the uses are the same real structure (worst: x86 without Parameter ID).

## Limits

- Classes need RTTI and a virtual function table. Others get plain structures without names.
- GCC support was tested on x86-64 Linux programs and on one small 32-bit and one 64-bit MinGW program, not on
  32-bit Linux, ARM64 or Clang ones.
- After functions were found, Ghidra's other analyzers look at them and may refine signatures they had set
  themselves before.
- "Preview" of a stripped GCC program shows no classes, because they would have to be created first.
- The std layouts are those of Microsoft release builds. Member names cannot be recovered.
- An element type of `std::vector` is a guess from use; `std::vector<void>` means it is unknown.
- One real structure is often split over several created ones (about two on average), when no call
  connects the functions using them. Base and derived classes, or an object and its first member, can
  end up merged.
- Fields are found from accesses only: untouched ones are missing, and a wide copy can hide two small
  fields. Field names are Ghidra's defaults.
- Values that are only copied, parameters that are never used, and those only passed to virtual functions stay undefined:
  nothing in the code tells their type.
- Functions that read registers which are neither parameters nor set are skipped, because their
  parameter list is unreliable. In Go programs with an unrecognized runtime that is most functions.
- Stack frame variables the decompiler never shows (saved registers, spills) stay undefined.
- Go on 386 returns results on the stack, and Ghidra's decompiler drops the stores to them: callers read the results
  back as in_stack_ values. Each such read is linked to the call before it, and where most callers of a function
  agree on the kind of a result (pointer, integer, float), the others take that type. Results whose callers do not
  agree, or that only one caller reads, keep what the decompiler made of them.
- In 64-bit Windows programs the in_stack_ values left are mostly arguments a caller does not store because the
  function never reads them (whole-program optimization); they are real parameters and stay.
- Arguments to functions that never return (panics, aborts) are not used as evidence: callers often pass whatever the
  registers hold, as Go's bounds-check panics do. Values only passed there stay undefined.
- Not a limit of this extension: on a large 64-bit Delphi 12 program (14 MB), Ghidra's own "Create Address Tables"
  analyzer ran out of memory even with 10 GB of heap. Turning that analyzer off let analysis finish.

## Tests

`test/build_bins.ps1` builds the C and C++ samples (MSVC). `test/run_test.ps1` runs one binary headless in a
throwaway profile: `-Mode base`, `-Mode truth`, then `-Mode quick`; `python test/score.py <tag>` and
`test/structs.py <tag>` compare them, `test/methods.py <tag>` scores methods. `test/gcc_methods.py <tag> <elf>` scores a
stripped GCC program against the unstripped one.
`test/build_clang.ps1` builds the same samples with clang-cl, and `test/build_rust_go.sh` builds a Rust (MSVC, with PDB) and
a Go program (x64 and 386, with DWARF); `score.py` skips functions the PDB has no type for (Rust's precompiled std).
Ghidra's DWARF import does not follow Go's calling convention, so Go programs are scored by `test/gosig.sh <tag>`
after a `-Mode base` run: `test/gotruth` places every word of the DWARF arguments and results where Go passes it
(registers on x64, the stack on 386), and `test/goscore.py` compares that with what the decompiler shows there.
`run_test.ps1 -Option 'Name=value'` sets another analysis option.

`test/make_gdt.sh` writes the two archives and compares their offsets with live processes. `test/teb.sh` checks how FS and
GS come out with Ghidra's TEB analyzer off, on, and in raw shellcode.
`test/scripts/UndefTestStrings.java` compares the parameters of a Delphi program with the string constants passed to them.
