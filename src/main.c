/*
 * elfview - a read-only ELF file inspector.
 *
 * Parses the ELF header, the program header table, the section header table,
 * and the symbol tables (.symtab / .dynsym), with support for both 32-bit
 * and 64-bit little- and big-endian objects.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "elf.h"

/* ------------------------------------------------------------------ */
/* byte order helpers                                                 */
/* ------------------------------------------------------------------ */

static uint16_t rd16(const unsigned char *p, int little) {
    return little ? (uint16_t)(p[0] | (p[1] << 8))
                  : (uint16_t)(p[1] | (p[0] << 8));
}

static uint32_t rd32(const unsigned char *p, int little) {
    return little ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                      ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24))
                  : ((uint32_t)p[3] | ((uint32_t)p[2] << 8) |
                     ((uint32_t)p[1] << 16) | ((uint32_t)p[0] << 24));
}

static uint64_t rd64(const unsigned char *p, int little) {
    if (little) {
        return (uint64_t)rd32(p, 1) | ((uint64_t)rd32(p + 4, 1) << 32);
    }
    return (uint64_t)rd32(p + 4, 0) | ((uint64_t)rd32(p, 0) << 32);
}

/* ------------------------------------------------------------------ */
/* string helpers                                                     */
/* ------------------------------------------------------------------ */

static const char *elf_type_str(unsigned t) {
    switch (t) {
    case ET_NONE: return "NONE (no file type)";
    case ET_REL:  return "REL (relocatable object)";
    case ET_EXEC:  return "EXEC (executable)";
    case ET_DYN:   return "DYN (shared object / PIE)";
    case ET_CORE:  return "CORE (core dump)";
    default:       return "unknown";
    }
}

static const char *elf_machine_str(unsigned m) {
    switch (m) {
    case EM_NONE:   return "None";
    case EM_M32:    return "Intel 80386";
    case EM_SPARC:  return "SPARC";
    case EM_386:    return "Intel 80386";
    case EM_68K:    return "Motorola 68000";
    case EM_88K:    return "Motorola 88000";
    case EM_860:    return "Intel 80860";
    case EM_MIPS:   return "MIPS";
    case EM_ARM:    return "ARM";
    case EM_X86_64: return "AMD x86-64";
    case EM_AARCH64: return "ARM AARCH64";
    case EM_RISCV:  return "RISC-V";
    case EM_LOONGARCH: return "LoongArch";
    default:        return "unknown";
    }
}

static const char *sh_type_str(unsigned t) {
    switch (t) {
    case SHT_NULL:           return "NULL";
    case SHT_PROGBITS:       return "PROGBITS";
    case SHT_SYMTAB:         return "SYMTAB";
    case SHT_STRTAB:         return "STRTAB";
    case SHT_RELA:           return "RELA";
    case SHT_HASH:           return "HASH";
    case SHT_DYNAMIC:        return "DYNAMIC";
    case SHT_NOTE:           return "NOTE";
    case SHT_NOBITS:         return "NOBITS";
    case SHT_REL:            return "REL";
    case SHT_SHLIB:          return "SHLIB";
    case SHT_DYNSYM:         return "DYNSYM";
    case SHT_INIT_ARRAY:     return "INIT_ARRAY";
    case SHT_FINI_ARRAY:     return "FINI_ARRAY";
    case SHT_PREINIT_ARRAY:  return "PREINIT_ARRAY";
    case SHT_GROUP:          return "GROUP";
    case SHT_SYMTAB_SHNDX:   return "SYMTAB_SHNDX";
    case SHT_GNU_HASH:       return "GNU_HASH";
    case SHT_GNU_verdef:     return "GNU_verdef";
    case SHT_GNU_verneed:    return "GNU_verneed";
    case SHT_GNU_versym:     return "GNU_versym";
    case SHT_LLVM_ADDRSIG:   return "LLVM_ADDRSIG";
    default:                 return "other";
    }
}

static const char *sh_flags_str(uint64_t f) {
    static char buf[128];
    buf[0] = '\0';
    struct { uint64_t bit; const char *name; } tbl[] = {
        { SHF_WRITE,     "W" },
        { SHF_ALLOC,     "A" },
        { SHF_EXECINSTR, "X" },
        { SHF_MERGE,     "M" },
        { SHF_STRINGS,   "S" },
        { SHF_INFO_LINK, "I" },
        { SHF_LINK_ORDER,"L" },
        { SHF_OS_NONCONFORMING, "O" },
        { SHF_GROUP,     "G" },
        { SHF_TLS,       "T" },
        { SHF_COMPRESSED,"C" },
    };
    for (size_t i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
        if (f & tbl[i].bit) {
            strncat(buf, tbl[i].name, sizeof(buf) - strlen(buf) - 1);
        }
    }
    return buf;
}

static const char *st_bind_str(unsigned b) {
    switch (b) {
    case STB_LOCAL:      return "LOCAL";
    case STB_GLOBAL:     return "GLOBAL";
    case STB_WEAK:       return "WEAK";
    case STB_GNU_UNIQUE: return "GNU_UNIQUE";
    default:             return "unknown";
    }
}

static const char *st_type_str(unsigned t) {
    switch (t) {
    case STT_NOTYPE:  return "NOTYPE";
    case STT_OBJECT:  return "OBJECT";
    case STT_FUNC:    return "FUNC";
    case STT_SECTION: return "SECTION";
    case STT_FILE:    return "FILE";
    case STT_COMMON:  return "COMMON";
    case STT_TLS:     return "TLS";
    case STT_GNU_IFUNC: return "GNU_IFUNC";
    default:          return "other";
    }
}

static const char *pt_type_str(unsigned t) {
    switch (t) {
    case PT_NULL:    return "NULL";
    case PT_LOAD:    return "LOAD";
    case PT_DYNAMIC: return "DYNAMIC";
    case PT_INTERP:  return "INTERP";
    case PT_NOTE:    return "NOTE";
    case PT_SHLIB:   return "SHLIB";
    case PT_PHDR:    return "PHDR";
    case PT_TLS:     return "TLS";
    case PT_GNU_EH_FRAME: return "GNU_EH_FRAME";
    case PT_GNU_STACK:    return "GNU_STACK";
    case PT_GNU_RELRO:    return "GNU_RELRO";
    case PT_GNU_PROPERTY: return "GNU_PROPERTY";
    default:         return "other";
    }
}

/* ------------------------------------------------------------------ */
/* file loading                                                       */
/* ------------------------------------------------------------------ */

static unsigned char *load_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "error: cannot open '%s'\n", path);
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz <= 0) { fclose(f); fprintf(stderr, "error: empty file\n"); return NULL; }
    rewind(f);
    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf) { fclose(f); fprintf(stderr, "error: out of memory\n"); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    *out_len = got;
    return buf;
}

/* Read a NUL-terminated string from a string table region. */
static const char *str_at(const unsigned char *buf, size_t len, uint64_t base,
                          uint64_t off) {
    if (base + off >= len) return "<out of range>";
    return (const char *)(buf + base + off);
}

/* ------------------------------------------------------------------ */
/* header dump                                                        */
/* ------------------------------------------------------------------ */

static void dump_ehdr(const unsigned char *buf, size_t len) {
    if (len < 16) { fprintf(stderr, "error: file too small for an ELF header\n"); return; }

    unsigned char ei_class = buf[4];
    unsigned char ei_data  = buf[5];
    unsigned char ei_version = buf[6];
    unsigned char ei_osabi = buf[7];

    int is64 = (ei_class == ELFCLASS64);
    int little = (ei_data == ELFDATA2LSB);

    fprintf(stdout, "[ELF header]\n");
    fprintf(stdout, "  Class           : %s\n",
            ei_class == ELFCLASS64 ? "ELF64" :
            ei_class == ELFCLASS32 ? "ELF32" : "invalid");
    fprintf(stdout, "  Data            : %s\n",
            little ? "little endian (2's complement)"
                   : "big endian (2's complement)");
    fprintf(stdout, "  ELF version     : %u\n", (unsigned)ei_version);
    fprintf(stdout, "  OS/ABI          : %u (%s)\n", (unsigned)ei_osabi,
            ei_osabi == ELFOSABI_NONE ? "UNIX - System V" :
            ei_osabi == ELFOSABI_LINUX ? "Linux" : "other");
    fprintf(stdout, "  ABI version     : %u\n", (unsigned)buf[8]);
    fprintf(stdout, "  Padding         : %u bytes\n", 7);

    size_t need = is64 ? 64 : 52;
    if (len < need) { fprintf(stderr, "error: truncated ELF header\n"); return; }

    uint16_t e_type      = rd16(buf + 16, little);
    uint16_t e_machine   = rd16(buf + 18, little);
    uint32_t e_version   = rd32(buf + 20, little);
    uint64_t e_entry, e_phoff, e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;

    if (is64) {
        e_entry    = rd64(buf + 24, little);
        e_phoff    = rd64(buf + 32, little);
        e_shoff    = rd64(buf + 40, little);
        e_flags    = rd32(buf + 48, little);
        e_ehsize   = rd16(buf + 52, little);
        e_phentsize= rd16(buf + 54, little);
        e_phnum    = rd16(buf + 56, little);
        e_shentsize= rd16(buf + 58, little);
        e_shnum    = rd16(buf + 60, little);
        e_shstrndx = rd16(buf + 62, little);
    } else {
        e_entry    = rd32(buf + 24, little);
        e_phoff    = rd32(buf + 28, little);
        e_shoff    = rd32(buf + 32, little);
        e_flags    = rd32(buf + 36, little);
        e_ehsize   = rd16(buf + 40, little);
        e_phentsize= rd16(buf + 42, little);
        e_phnum    = rd16(buf + 44, little);
        e_shentsize= rd16(buf + 46, little);
        e_shnum    = rd16(buf + 48, little);
        e_shstrndx = rd16(buf + 50, little);
    }

    fprintf(stdout, "  Type            : 0x%04X (%s)\n", e_type, elf_type_str(e_type));
    fprintf(stdout, "  Machine         : 0x%04X (%s)\n", e_machine, elf_machine_str(e_machine));
    fprintf(stdout, "  Version         : %u\n", e_version);
    fprintf(stdout, "  Entry point     : 0x%llX\n", (unsigned long long)e_entry);
    fprintf(stdout, "  Program headers : %u at offset 0x%llX (entry size %u)\n",
            e_phnum, (unsigned long long)e_phoff, e_phentsize);
    fprintf(stdout, "  Section headers : %u at offset 0x%llX (entry size %u)\n",
            e_shnum, (unsigned long long)e_shoff, e_shentsize);
    fprintf(stdout, "  Flags           : 0x%08X\n", e_flags);
    fprintf(stdout, "  ELF header size : %u\n", e_ehsize);
    fprintf(stdout, "  Section name strtab index: %u\n", e_shstrndx);
}

/* ------------------------------------------------------------------ */
/* section headers                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t name, type;
    uint64_t flags, addr, offset, size, link, info, addralign, entsize;
} ElfSection;

static int read_sections(const unsigned char *buf, size_t len, int is64, int little,
                         uint64_t shoff, uint16_t shnum, uint16_t shentsize,
                         ElfSection *out) {
    if (!shoff || !shnum) return 0;
    for (uint16_t i = 0; i < shnum; i++) {
        size_t off = (size_t)(shoff + (uint64_t)i * shentsize);
        if (off + shentsize > len) return -1;
        const unsigned char *p = buf + off;
        ElfSection *s = &out[i];
        s->name  = rd32(p, little);
        s->type  = rd32(p + 4, little);
        if (is64) {
            s->flags   = rd64(p + 8, little);
            s->addr    = rd64(p + 16, little);
            s->offset  = rd64(p + 24, little);
            s->size    = rd64(p + 32, little);
            s->link    = rd32(p + 40, little);
            s->info    = rd32(p + 44, little);
            s->addralign = rd64(p + 48, little);
            s->entsize = rd64(p + 56, little);
        } else {
            s->flags   = rd32(p + 8, little);
            s->addr    = rd32(p + 12, little);
            s->offset  = rd32(p + 16, little);
            s->size    = rd32(p + 20, little);
            s->link    = rd32(p + 24, little);
            s->info    = rd32(p + 28, little);
            s->addralign = rd32(p + 32, little);
            s->entsize = rd32(p + 36, little);
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* symbol table                                                       */
/* ------------------------------------------------------------------ */

static void dump_symbols(const unsigned char *buf, size_t len, int is64, int little,
                         const ElfSection *secs, uint16_t shnum,
                         const ElfSection *shstr, const ElfSection *symtab,
                         const char *label) {
    if (symtab->entsize == 0) return;

    /* Section headers array index of the string table is in symtab->link. */
    if (symtab->link >= shnum) return;
    const ElfSection *strtab = &secs[symtab->link];
    uint64_t str_off = strtab->offset;
    uint64_t str_size = strtab->size;

    uint32_t entsize = (uint32_t)symtab->entsize;
    if (entsize == 0) return;
    uint64_t count = symtab->size / entsize;

    fprintf(stdout, "[%s] %llu symbol(s)\n", label, (unsigned long long)count);
    fprintf(stdout, "  %-14s %-12s %-10s %-8s %-18s %s\n",
            "value", "size", "type", "bind", "section", "name");

    for (uint64_t i = 0; i < count && i < 100000; i++) {
        size_t off = (size_t)(symtab->offset + i * entsize);
        if (off + entsize > len) break;
        const unsigned char *p = buf + off;

        uint32_t st_name;
        uint64_t st_value, st_size;
        unsigned char st_info, st_other;
        uint16_t st_shndx;

        if (is64) {
            st_name  = rd32(p, little);
            st_info  = p[4];
            st_other = p[5];
            st_shndx = rd16(p + 6, little);
            st_value = rd64(p + 8, little);
            st_size  = rd64(p + 16, little);
        } else {
            st_name  = rd32(p, little);
            st_value = rd32(p + 4, little);
            st_size  = rd32(p + 8, little);
            st_info  = p[12];
            st_other = p[13];
            st_shndx = rd16(p + 14, little);
        }
        (void)st_other;

        unsigned st_bind = st_info >> 4;
        unsigned st_type = st_info & 0xF;

        const char *secname = "<none>";
        if (st_shndx == SHN_ABS) secname = "ABS";
        else if (st_shndx == SHN_COMMON) secname = "COMMON";
        else if (st_shndx < shnum) {
            const ElfSection *s = &secs[st_shndx];
            secname = str_at(buf, len, shstr->offset, s->name);
        }

        const char *name = "<invalid>";
        if (st_name < str_size) {
            const char *cand = str_at(buf, len, str_off, st_name);
            if (cand < (const char *)(buf + len)) name = cand;
        }

        fprintf(stdout, "  0x%06llX 0x%08llX %-10s %-8s %-18s %s\n",
                (unsigned long long)st_value, (unsigned long long)st_size,
                st_type_str(st_type), st_bind_str(st_bind), secname, name);
    }
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

static void usage(const char *exe) {
    fprintf(stderr,
        "elfview - read-only ELF file inspector\n\n"
        "Usage: %s <file> [--symbols]\n\n"
        "Options:\n"
        "  --symbols    also list the symbol table entries\n"
        "  --help       show this help\n", exe);
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(argv[0]); return 2; }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        usage(argv[0]);
        return 0;
    }
    int want_symbols = 0;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--symbols") == 0) want_symbols = 1;
    }

    size_t len = 0;
    unsigned char *buf = load_file(argv[1], &len);
    if (!buf) return 1;

    fprintf(stdout, "ELFVIEW - %s (%zu bytes)\n", argv[1], len);
    fprintf(stdout, "==================================================================\n");

    if (len < 16 || memcmp(buf, "\177ELF", 4) != 0) {
        fprintf(stderr, "error: not an ELF file (bad magic)\n");
        free(buf);
        return 1;
    }

    int is64 = (buf[4] == ELFCLASS64);
    int little = (buf[5] == ELFDATA2LSB);

    dump_ehdr(buf, len);

    /* Program headers. */
    size_t need = is64 ? 64 : 52;
    if (len < need) { free(buf); return 1; }
    uint64_t e_phoff, e_shoff;
    uint16_t e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
    if (is64) {
        e_phoff = rd64(buf + 32, little);
        e_shoff = rd64(buf + 40, little);
        e_phentsize = rd16(buf + 54, little);
        e_phnum = rd16(buf + 56, little);
        e_shentsize = rd16(buf + 58, little);
        e_shnum = rd16(buf + 60, little);
        e_shstrndx = rd16(buf + 62, little);
    } else {
        e_phoff = rd32(buf + 28, little);
        e_shoff = rd32(buf + 32, little);
        e_phentsize = rd16(buf + 42, little);
        e_phnum = rd16(buf + 44, little);
        e_shentsize = rd16(buf + 46, little);
        e_shnum = rd16(buf + 48, little);
        e_shstrndx = rd16(buf + 50, little);
    }

    fprintf(stdout, "\n[program headers]\n");
    for (uint16_t i = 0; i < e_phnum; i++) {
        size_t off = (size_t)(e_phoff + (uint64_t)i * e_phentsize);
        if (off + e_phentsize > len) break;
        const unsigned char *p = buf + off;
        uint32_t p_type = rd32(p, little);
        uint32_t p_flags = rd32(p + 4, little);
        uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
        if (is64) {
            p_flags = rd32(p + 4, little);
            p_offset = rd64(p + 8, little);
            p_vaddr  = rd64(p + 16, little);
            p_paddr  = rd64(p + 24, little);
            p_filesz = rd64(p + 32, little);
            p_memsz  = rd64(p + 40, little);
            p_align  = rd64(p + 48, little);
        } else {
            p_offset = rd32(p + 4, little);
            p_vaddr  = rd32(p + 8, little);
            p_paddr  = rd32(p + 12, little);
            p_filesz = rd32(p + 16, little);
            p_memsz  = rd32(p + 20, little);
            p_flags  = rd32(p + 24, little);
            p_align  = rd32(p + 28, little);
        }
        fprintf(stdout, "  %-14s offset=0x%08llX vaddr=0x%08llX paddr=0x%08llX filesz=0x%llX memsz=0x%llX align=0x%llX flags=%c%c%c\n",
                pt_type_str(p_type),
                (unsigned long long)p_offset, (unsigned long long)p_vaddr,
                (unsigned long long)p_paddr,
                (unsigned long long)p_filesz, (unsigned long long)p_memsz,
                (unsigned long long)p_align,
                (p_flags & 4) ? 'R' : '-', (p_flags & 2) ? 'W' : '-',
                (p_flags & 1) ? 'X' : '-');
    }

    /* Section headers. */
    ElfSection *secs = NULL;
    ElfSection shstr_storage;
    memset(&shstr_storage, 0, sizeof(shstr_storage));

    if (e_shnum && e_shoff) {
        secs = (ElfSection *)calloc(e_shnum, sizeof(ElfSection));
        if (!secs) { free(buf); return 1; }
        if (read_sections(buf, len, is64, little, e_shoff, e_shnum, e_shentsize, secs) != 0) {
            fprintf(stderr, "error: truncated section header table\n");
            free(secs);
            free(buf);
            return 1;
        }
        if (0) (void)e_shnum;

        fprintf(stdout, "\n[section headers]\n");
        if (e_shstrndx < e_shnum) {
            shstr_storage = secs[e_shstrndx];
        } else {
            shstr_storage.offset = 0;
            shstr_storage.size = 0;
        }

        fprintf(stdout, "  %-20s %-12s %-10s %-10s %-12s %s\n",
                "name", "type", "addr", "offset", "size", "flags");
        for (uint16_t i = 0; i < e_shnum; i++) {
            const ElfSection *s = &secs[i];
            const char *nm = (shstr_storage.size && s->name < shstr_storage.size)
                             ? str_at(buf, len, shstr_storage.offset, s->name)
                             : "";
            fprintf(stdout, "  %-20s %-12s 0x%08llX 0x%08llX 0x%08llX %s\n",
                    nm, sh_type_str(s->type),
                    (unsigned long long)s->addr, (unsigned long long)s->offset,
                    (unsigned long long)s->size, sh_flags_str(s->flags));
        }

        if (want_symbols) {
            for (uint16_t i = 0; i < e_shnum; i++) {
                if (secs[i].type == SHT_SYMTAB) {
                    dump_symbols(buf, len, is64, little, secs, e_shnum,
                                 &shstr_storage, &secs[i], "symbols (.symtab)");
                    fprintf(stdout, "\n");
                }
            }
        }
    }

    free(secs);
    free(buf);
    return 0;
}
