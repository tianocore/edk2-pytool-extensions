# PR Evaluation (stuart_pr_eval)

`stuart_pr_eval` compares the current branch with a PR target and reports which
packages need to be tested. CI pipelines use it to skip packages a change
cannot affect.

```cmd
stuart_pr_eval -c .pytool/CISettings.py --pr-target origin/master
```

Each package is chosen by the first policy that applies:

| Policy | Builds the package when |
| ------ | ----------------------- |
| 0 | a changed file is outside every package (builds all packages) |
| 1 | `PrEvalSettingsManager.FilterPackagesToTest()` returns it |
| 2 | a changed file is inside the package |
| 3 | a public file (DEC or a DEC `[Includes]` folder) of a package it depends on changed |
| 4 | a changed module is used by the DSC from `GetPlatformDscAndConfig()` |
| 5 | a changed library INF is used by the DSC named in `PrEval: DscPath` of the package CI YAML |

| Option | Description |
| ------ | ----------- |
| `--pr-target` | Branch to compare against (required), for example `origin/master` |
| `--output-csv-format-string` | Print the packages to test as a CSV, for example `test={pkgcsv}` |
| `--output-count-format-string` | Print how many packages to test, for example `count={pkgcount}` |
| `--host-test-selection` | Opt-in: also select the host-based unit tests of each package (see below) |

## Host test selection

By default, a package that needs testing builds its whole host-based unit test
DSC and runs every test executable in it. With
`--host-test-selection <file.json>`, `stuart_pr_eval` also works out, for each
package it reports, which test INFs the changed files can affect, and writes
that selection to a JSON file. A CI build plugin can then build only those
tests (`build -p <DSC> -m <test INF>`) and run only their executables.
Without the option nothing changes.

!!! warning
    Run it after submodules are checked out (for edk2, after `stuart_setup`).
    A source, `-I` folder or DEC `[Includes]` folder in a submodule that is not
    checked out makes the package FULL, and the test frameworks are
    submodules, so without them most packages are FULL.

The selection is made from source files alone, before anything is built. For
each host test DSC it maps:

1. every test module (a `HOST_APPLICATION` that is not a library) to every
   library it can link: NULL libraries and every instance its library classes
   are mapped to, in any section scope and in the component's own
   `<LibraryClasses>` (both count, as an override can sit in an `!if`
   branch), followed recursively;
2. every module to every file it reads to compile: its `[Sources]` and
   everything they reach through `#include`, on the include path BaseTools
   uses (source folders, module folder, package folders and DEC `[Includes]`),
   NASM `%include` and MASM `include` in assembly files, the headers
   BaseTools AutoGen includes for the module type (read from the workspace's
   `BaseTools/Source/Python/AutoGen/GenC.py`, with a built-in copy if it is
   not there; a `GenC.py` whose table cannot be read makes the package FULL),
   plus forced includes (`/FI`, `-FI`, `-include`, `-imacros`) and
   include folders (`/I`, `-I`, `-isystem`, `-iquote`, `-idirafter`,
   `/external:I`) from `[BuildOptions]` of the INF and the DSC, with INF and
   DSC macros expanded.

Every `!if` branch of a DSC and every `#if` branch of a source is taken, and
every same-named header on the include path is followed, so the map is a
superset of what any single build reads. The selection can contain more tests
than needed, never fewer.

For each changed file:

| Changed file | Result |
| ------------ | ------ |
| compiled or read by a test, directly or through a linked library | that test is selected |
| a header (or any source) added or deleted | also every test that `#include`s a file of that name |
| in a test's folder (sources, helpers, test data) | that test is selected |
| a host test DSC or any file it includes (whatever its name), a DEC a host module lists, a CI YAML | FULL |
| in `BaseTools`, outside every package, or of a type no test reads (including `.txt`) | FULL (listed as unresolved) |
| read by a host DSC component that no test links (built only by a full run) | FULL (listed as unresolved) |
| read by a library that a non-test host DSC component also links | FULL (listed as unresolved) |
| ASL, VFR, FDF, UNI, documents (`.md`, `.rst`, images), a DSC or DEC no host test uses | reported only |

A package is **FULL** when any file makes it FULL, or when its host DSCs
cannot be fully resolved (a missing file, an unresolved macro, a macro defined
with more than one value, an INF or DEC that cannot be parsed, a source or
include folder in a submodule that is not checked out, a DSC with no tests). FULL means: build and run every host
test, exactly as without selection. A module with a computed include
(`#include MACRO`), an include the scan cannot read, an unreadable source, or
a forced include that cannot be found has its tests selected for every change
to a file in a package.

### Host test DSCs

The host test DSC of a package is the `DscPath` of `HostUnitTestCompilerPlugin`
in the package's `<Package>.ci.yaml`. A settings manager can name the DSCs
itself by overriding `PrEvalSettingsManager.GetHostTestDscs()`:

```python
class Settings(CiBuildSettingsManager, PrEvalSettingsManager):
    def GetHostTestDscs(self, packageName: str) -> list:
        return [f"{packageName}/Test/{packageName}HostTest.dsc"]
```

Return `None` (the default) to use the CI YAML, or an empty list for a package
without host tests (it is reported FULL).

### Macros

DSC macros get the values BaseTools gets as `-D` in the package's NOOPT build:
the `BLD_*_` and `BLD_NOOPT_` build variables, plus the `Defines` of the
package CI YAML (as `stuart_ci_build` adds them; a value already set, such as
one from the command line, is kept). Give `stuart_pr_eval` the same `BLD_`
values on the command line as `stuart_ci_build`. A `NAME=VALUE` without `BLD_`
is not a DSC macro, in the build or here.

A macro that names a file can resolve to only one value. The package is FULL
when a DSC defines a macro with more than one value (`DEFINE` or `EDK_GLOBAL`
in any section, or a `[Defines]` keyword, for example in the branches of an
`!if`) and uses it on a line other than a conditional, `!error` or
`!message` directive, when an `EDK_GLOBAL` has more than one
value, or when an INF `DEFINE` has more than one value (for example a
different one in `[BuildOptions.X64]` and `[BuildOptions.IA32]`). A value
given as above settles a DSC macro; it does not reach INF macros, in the build
or here. Build option values are expanded with INF and DSC
macros, nested macros and `$(MODULE_DIR)`.

### Output

```json
{
  "version": 1,
  "pr_target": "origin/master",
  "changed_files": [{"path": "MdePkg/Library/BaseLib/String.c", "status": "M"}],
  "packages": {
    "MdePkg": {
      "decision": "SELECTED",
      "dscs": ["MdePkg/Test/MdePkgHostTest.dsc"],
      "tests": [
        {
          "dsc": "MdePkg/Test/MdePkgHostTest.dsc",
          "inf": "MdePkg/Test/GoogleTest/Library/BaseLib/GoogleTestBaseLib.inf",
          "reasons": ["links BaseLib, which reads MdePkg/Library/BaseLib/String.c"]
        }
      ],
      "notes": []
    },
    "MdeModulePkg": {
      "decision": "FULL",
      "dscs": ["MdeModulePkg/Test/MdeModulePkgHostTest.dsc"],
      "full_reasons": ["MdeModulePkg/Test/MdeModulePkgHostTest.dsc: host test DSC changed"],
      "unresolved": [],
      "notes": []
    }
  }
}
```

Paths are workspace or packages path relative. A test built by several DSCs is
listed once per DSC. `SELECTED` with an empty `tests` list means no host test
of the package can be affected. A package missing from the file is FULL.
