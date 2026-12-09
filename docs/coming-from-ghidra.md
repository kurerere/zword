# Coming from Ghidra or IDA

Zword can import names, comments, and function prototypes from a Ghidra XML export, then export saved annotations as a script for a Ghidra project. It reads the exchange files as data; it does not execute imported code or read a Ghidra or IDA database. This is a workflow guide, not a current peer comparison. [Evidence status](../benchmarks/evidence-status.md)

For a small program you own, compile this source and give the executable the name `preview` (or `preview.exe` on Windows):

```c
int add_one(int value) { return value + 1; }
int main(void) { return add_one(7) == 8 ? 0 : 1; }
```

Use your actual executable path and project name in the commands below.

## 1. Export from Ghidra

In the Ghidra GUI, select **File > Export Program…** and choose **XML**. For a project that already contains the program, the headless route uses [`ZwExportXml.java`](../examples/ghidra/ZwExportXml.java):

```text
analyzeHeadless <project-dir> <project-name> -process preview -noanalysis -readOnly \
  -scriptPath examples/ghidra -postScript ZwExportXml.java preview.xml
```

Run this from a directory that does not itself contain `ZwExportXml.java`: Ghidra resolves a script name against the working directory first. Check the produced XML before importing it.

## 2. Import into zword

```text
zword interop-import ./preview preview.xml --dry-run
zword interop-import ./preview preview.xml
```

The dry run writes nothing. Inspect `verification` for the file digest and image-address match, `addresses` for any image-base move, `types.prototypes` for stated, promoted, and text-only signatures, and `skipped` for reasons. A file that fails identity checks is rejected. An imported statement is an annotation, not an observation of the binary's behavior.

| Exchange content | Stored as | Displayed in |
| --- | --- | --- |
| Function and label names | `function_name`, `global_name` annotations | Answers with `name_source: "imported"` |
| End-of-line, pre, post, plate, repeatable, and function comments | `address_comment`, `function_comment` | Rows and pseudocode with `comment_source: "imported"` |
| A function prototype whose types are known | `type.function_signature` plus the source text | Decompilation header and parameters when applicable |
| Typedefs and named structures needed by a promoted prototype | `type.typedef` | Type names in a rendered signature |
| Other prototypes and type declarations | Text annotations | `annotations` and exports |

A prototype remains text rather than becoming a rendered signature when a type is unknown (`type_unknown`), every type is a placeholder (`type_placeholder`), Zword has no function there (`type_no_function`), an existing declared or debug-info signature takes precedence (`type_kept`), or the declaration cannot be parsed (`type_unparsed`). `--types text` keeps all imported prototypes as text. Generated names and unchanged names may also be skipped; inspect the dry-run counts for your file.

## 3. See it in `decompile`

```text
zword decompile ./preview <function-address>
```

For the authored `add_one` example, set a prototype in Ghidra before exporting, then inspect `types.signature` in the Zword answer. Its `decl` states the imported prototype; `source`, `from`, and `origin` identify the exchange format and file digest. `header_rewritten` is `false` when the displayed header does not use it. If the counts disagree in an unnamed function, the header shows the declared types and names of the parameters both have, keeps the inferred types of parameters only the code has, leaves out parameters only the prototype has, and `header_partial` says which; the answer is then `partial`. A function the binary names keeps its header when the counts disagree.

Imported names and comments retain `name_source` or `comment_source: "imported"` with their origin. An annotation typed in Zword is marked separately. Bytes, symbols, and other source metadata remain observed; recovered function boundaries and pseudocode remain inferred. Zword does not establish whether a person typed a Ghidra declaration or its analysis generated it. Use `--no-types` or `--no-annotations` to view text without those overlays.

## 4. Take zword's results back

```text
zword interop-export ./preview --format ghidra_script --out ZwordAnnotations.java
analyzeHeadless <project-dir> <project-name> -process preview -noanalysis \
  -scriptPath <directory-of-ZwordAnnotations.java> -postScript ZwordAnnotations.java
```

The generated script checks the program digest, accounts for an image-base difference, and applies supported names, comments, function starts, and prototypes as user-defined project data. Review its reported applied and failed counts. Annotations originally imported from Ghidra also appear in this export; use the project and file you intend to update. A signature with a calling-convention spelling that Ghidra rejects remains listed as a failure rather than silently disappearing.

## Not carried over

- Ghidra and IDA project databases are not read; export a supported exchange file first.
- The other decompiler's local and register variable names, bookmarks, equates, and references are not imported.
- Enum and function-pointer declarations can remain text when their types cannot be promoted.
- Structure layouts can be stored as text without applying their fields to pseudocode.
- Annotations do not travel inside `sweep-export` archives; use `annotations-export` and `annotations-import`.
- An exchange file is tied to the exact binary from which it was made.

## IDA

`zword interop-import` reads an IDC dump or MAP export, and `zword interop-export --format idapython` writes a script to review and run in IDA. The IDA route has been checked as text against documented syntax; no licensed IDA execution or current matched peer result is claimed here. Unknown prototype types remain text under the same rule as Ghidra XML.
