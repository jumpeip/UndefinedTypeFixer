# UndefinedTypeFixer

Ghidra 12.2 extension. After every other analyzer has finished, it decompiles each function, follows
values through the p-code within and between functions, and replaces `undefined` types with the
types it can infer: parameters, returns, local variables, stack frame variables and globals. Pointers
that are accessed at fixed offsets get a new structure. In Microsoft C++ programs it also recovers classes
from RTTI and recognizes `std::string` and `std::vector`.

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
   registers, constants, and how many bytes of a result callers read.
3. Evidence spreads over the whole call graph and loses strength at every step. Contradictions
   leave the value undefined. What one caller passes is never used to type another caller.
4. Signatures and globals are committed, affected functions are decompiled again (3 rounds at most),
   structures are created, and local variables follow.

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

For every class whose virtual function table Ghidra's RTTI analyzer found (Microsoft compilers, x86 and x64):

- The class structure is filled in: typed table pointers (also those of further base classes), inherited
  members, members found from use. The description lists the base classes.
- `<class>_vftable` structures hold the virtual functions as typed function pointers, so virtual calls
  decompile as `(*this->vftable->vfunc_1)(...)`.
- Unnamed virtual functions, constructors and destructors move into the class as `__thiscall` methods.
  Functions that already have a name keep it. Other functions taking the object get a typed parameter, but
  are not moved: nothing proves that they are methods.
- Local pointers to objects constructed in place get the class type.

`std::string`, `std::wstring` and `std::vector<T>` are recognized, also as members, by how they are used: the
capacity check against 15 or 7, and the arithmetic between begin, end and capacity.

Ghidra's `RecoverClassesFromRTTIScript.java` can be run first; its structures are kept and used.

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
| Recover classes from RTTI | on | |
| Recognize std::string and std::vector | on | |
| Replace vague types set by other analyzers with structures | off | also covers `longlong`, `void *` etc. that Decompiler Parameter ID had set |
| Use integers when nothing is known | off | removes more undefined types, by guessing |
| Report file | | |

## Accuracy

Binaries were analyzed without their PDB, then compared with it. Only parameters and returns that the
decompiler showed as undefined before are counted.

| | right type | new structure | pointer, other or vague target | wrong | still undefined |
|---|---|---|---|---|---|
| x64 C + static CRT | 38% | 17% | 15% | 6% | 25% |
| x86 C + static CRT | 31% | 8% | 6% | 7% | 47% |
| x64 C++ application | 41% | 24% | 23% | 5% | 7% |
| x64 C, Decompiler Parameter ID off | 49% | 18% | 13% | 11% | 10% |
| x86 C, Decompiler Parameter ID off | 36% | 8% | 12% | 12% | 32% |
| x64 C++ classes sample | 43% | 14% | 16% | 6% | 22% |
| x86 C++ classes sample | 34% | 6% | 9% | 8% | 43% |

The C rows were measured before class recovery was added.

Methods (constructors, destructors, virtual functions) assigned to the right class: 70 of 70 in the x64 classes
sample, 76 of 77 on x86, 59 of 66 in the C++ application, where 3 constructors were taken for destructors.

"New structure" means the PDB has a structure there too. Where one created structure is used in several
places, 79% to 97% of the uses are the same real structure (worst: x86 without Parameter ID).

## Limits

- Classes need RTTI and a virtual function table, and only the Microsoft layout is supported. GCC/Clang
  programs get plain structures. Classes without virtual functions do too, without names.
- The std layouts are those of release builds. Member names cannot be recovered.
- An element type of `std::vector` is a guess from use; `std::vector<void>` means it is unknown.
- One real structure is often split over several created ones (about two on average), when no call
  connects the functions using them. Base and derived classes, or an object and its first member, can
  end up merged.
- Fields are found from accesses only: untouched ones are missing, and a wide copy can hide two small
  fields. Field names are Ghidra's defaults.
- Functions that read registers which are neither parameters nor set are skipped, because their
  parameter list is unreliable. In Go programs with an unrecognized runtime that is most functions.
- Stack frame variables the decompiler never shows (saved registers, spills) stay undefined.

## Tests

`test/build_bins.ps1` builds the C samples (MSVC). `test/run_test.ps1` runs one binary headless in a
throwaway profile: `-Mode base`, `-Mode truth`, then `-Mode quick`; `python test/score.py <tag>` and
`test/structs.py <tag>` compare them.
