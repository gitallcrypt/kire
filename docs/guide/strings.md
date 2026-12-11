# Strings

Every string in a file, with its address, where it came from and the code that uses it. Part of the [user guide](README.md).

## Strings

`--strings` lists every string in the file. It is not an objdump option. It
is like `strings` from binutils, but it knows about the file format.

```
$ kire --strings wres.exe
...
Address           File off  Encoding  Origin                                    String
0000000140002036  00000636  utf-16le  .rdata                                    "Caption text"
                  xrefs: 14000100b
000000014000210a  0000070a  ascii     import kernel32.dll                       "ExitProcess"
00000001400053d8  00000fd8  utf-16le  RT_VERSION/1/0409:040904b0/CompanyName    "Example Corp"
00000001400055ee  000011ee  utf-16le  RT_DIALOG/100/0409:caption                "About Demo"
0000000140005736  00001336  utf-16le  RT_MENU/200/0409:item 1001                "&Open..."
000000014000585c  0000145c  utf-16le  RT_STRING/101/0409                        "Hello from the string table"
```

Each string is shown with:

- **Address:** its virtual address, or `-` if those bytes aren't loaded into
  memory, as in `.comment` or `.strtab`.
- **File off:** its file offset.
- **Encoding:** the text encoding.
- **Origin:** where it was found.
- **xrefs:** the instructions and data that refer to it.

Where the strings come from:

- **Raw scan:** every byte of the file is scanned for runs of printable text
  in ASCII, UTF-8, UTF-16 and UTF-32. This includes all sections, the file
  headers, and overlay data after the last section. The origin is the
  section name, `(headers)`, `(file)` or `(overlay)`. Wide-character runs
  must be mostly ASCII, which filters out most garbage.
- **Windows resources:** each resource is parsed according to its format,
  and the origin is shown as `TYPE/NAME/LANG` with details:
  - string tables, under the string's own ID (`RT_STRING/101/0409`);
  - version info (`RT_VERSION/1/0409:040904b0/CompanyName`);
  - manifests, one entry per line;
  - dialogs: caption, font, control text and window classes;
  - menus, including extended menus;
  - message tables, in ANSI and Unicode;
  - resource names;
  - RCDATA, HTML and custom resource types, which are scanned for text.

  Icons, bitmaps and fonts are skipped.
- **.NET assemblies:** the metadata version, the `#Strings` heap (type and
  member names) and the `#US` heap (string literals).
- **PE imports and exports:** DLL names, imported function names, export
  names and forwarders.
- **Built by code:** strings that never exist in the file as such, because
  the code writes them with stores. Compilers do this for `strcpy(p,
  "hello")` or `char s[] = "..."` (8 bytes at a time as immediates, 16
  bytes copied from read-only data, AArch64's `mov`/`movk`), and malware
  does it to hide its strings. They are found by lifting every function
  (x86, x86-64, AArch64), listed after the others at the first instruction
  that writes them, with origin `built by code`, and the instructions that
  write them as their references (`store`). Wide ones (`L"..."`) too.

```
0000000000001236  -         ascii     built by code  "hello world, this is"
                  xrefs: 1236 <fill+0x16> (store), 1239 <fill+0x19> (store)
```

Strings found by parsing replace raw-scan matches over the same bytes. They
are always listed, whatever their length, so a dialog button like "OK"
still appears.

References (xrefs):

- **Code:** in x86 and x86-64 code these are RIP-relative operands,
  absolute addresses and immediates. In AArch64 code they are `adrp`
  followed by `add`/`ldr`, and `adr`.
- **Data:** pointers in data sections, and dynamic relocations, for example
  a `const char *table[]`.
- **Object files:** relocations are used instead.

When every reference points a few bytes into a scanned run, the string is
trimmed to start at the referenced byte. This removes stray characters
picked up from neighbouring data.

`--string-format json` prints one JSON document per object, and `csv`
prints a table with a header row. Both are meant for scripts. `-j SECTION`
limits the output to one section.
