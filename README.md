# elfview

A read-only ELF inspector for Windows.

`elfview` parses ELF executables, shared objects and relocatable files and
prints their structure: the ELF header, the program header table, the section
header table, and the symbol table.

Both 32-bit and 64-bit objects are supported, in little-endian and
big-endian byte order.

## Features

- Full `e_ident` decoding: class, data encoding, version, OS/ABI
- ELF header: type (relocatable, executable, shared object, core), machine,
  entry point, program and section header offsets
- Program headers with offset, virtual address, physical address, file size,
  memory size, alignment and the decoded `R`/`W`/`X` flags
- Section headers with the section name, type, address, file offset, size and
  the decoded flag letters
- Symbol table (`.symtab`) with value, size, symbol type, binding, the
  owning section and the symbol name

## Build

Requires LLVM (`clang-cl`), the Windows SDK 10 and the MSVC import libraries.

```bat
build.bat
build.bat clean
```

The binary is written to `build\elfview.exe`.

## Usage

```bat
elfview.exe <file> [--symbols]
```

| Option | Description |
| --- | --- |
| `--symbols` | Also list the symbol table entries |
| `--help` | Show the usage summary |

Example:

```bat
elfview.exe kernel.elf --symbols
```

## Sample output

```
[ELF header]
  Class           : ELF64
  Data            : little endian (2's complement)
  Type            : 0x0003 (DYN (shared object / PIE))
  Machine         : 0x003E (AMD x86-64)
  Entry point     : 0x1290

[program headers]
  LOAD           offset=0x00000000 vaddr=0x00000000 filesz=0x28D memsz=0x28D flags=R--
  LOAD           offset=0x00000290 vaddr=0x00001290 filesz=0x11  memsz=0x11  flags=R-X

[section headers]
  name                 type         addr       offset     size            flags
  .text                PROGBITS     0x00001290 0x00000290 0x00000011 AX
  .symtab              SYMTAB       0x00000000 0x00000400 0x00000078

[symbols (.symtab)] 5 symbol(s)
  value          size         type       bind     section            name
  0x001290 0x00000011 FUNC       GLOBAL   .text              _start
  0x003328 0x00000008 OBJECT     GLOBAL   .data              counter
```

## Notes

- Useful when writing a bootloader or a freestanding kernel: cross-compile
  with `clang --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlib`
  and inspect the result here even without a Linux host.
- The section name string table is located through `e_shstrndx`; symbol names
  come from the table referenced by the symbol table's `sh_link` field.

## License

MIT. See [LICENSE](LICENSE).
