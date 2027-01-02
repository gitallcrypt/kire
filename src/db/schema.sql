-- rsobjdump project database (SQLite).
--
-- One row in `binaries` per analysed file. `dependencies` links a binary to
-- the libraries it needs (resolved_id is the library's row when it is in the
-- project); `imports` links each imported symbol to the exported symbol that
-- provides it. `functions` lists the functions found in each binary and
-- `calls` the call instructions between them (and to imported symbols).

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS binaries (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,              -- file name
    path        TEXT NOT NULL UNIQUE,       -- absolute path; archive members as "lib.a(member.o)"
    sha256      TEXT NOT NULL,
    size        INTEGER NOT NULL,
    format      TEXT NOT NULL,              -- BFD-style target name, e.g. pei-x86-64
    arch        TEXT NOT NULL,              -- e.g. i386:x86-64
    kind        TEXT NOT NULL,              -- executable, shared-library, object, core, unknown
    bits        INTEGER NOT NULL,
    endian      TEXT NOT NULL,
    entry       INTEGER,
    image_base  INTEGER,
    soname      TEXT,                       -- ELF DT_SONAME, PE export name, Mach-O install name
    interpreter TEXT,                       -- ELF PT_INTERP
    rpath       TEXT,                       -- ':'-separated
    runpath     TEXT,
    build_id    TEXT,                       -- ELF build-id, PE PDB GUID+age, Mach-O UUID
    pdb_path    TEXT,
    explicit    INTEGER NOT NULL,           -- 1: added by the user, 0: pulled in as a dependency
    added_at    TEXT NOT NULL,
    functions_scanned INTEGER NOT NULL DEFAULT 0, -- 1: `functions` and `calls` are filled in
    debug_file  TEXT,                       -- separate debug file used (PDB, .debug, .dSYM)
    debug_kind  TEXT,                       -- pdb, dwarf
    debug_note  TEXT,                       -- what was looked for, when nothing matched
    types_scanned INTEGER NOT NULL DEFAULT 0, -- 1: `types` are filled in
    lang        TEXT                        -- JSON: languages and facts (Go version, compiler, ...)
);
CREATE INDEX IF NOT EXISTS binaries_name ON binaries(name);
CREATE INDEX IF NOT EXISTS binaries_sha256 ON binaries(sha256);

CREATE TABLE IF NOT EXISTS sections (
    binary_id   INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    idx         INTEGER NOT NULL,
    name        TEXT NOT NULL,
    vma         INTEGER NOT NULL,
    size        INTEGER NOT NULL,
    file_offset INTEGER NOT NULL,
    flags       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sections_binary ON sections(binary_id);

CREATE TABLE IF NOT EXISTS dependencies (
    id            INTEGER PRIMARY KEY,
    binary_id     INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    library       TEXT NOT NULL,            -- as written in the binary
    kind          TEXT NOT NULL,            -- needed, interpreter, delay-load, weak, reexport, lazy, upward
    lookup        TEXT NOT NULL,            -- found, not-found, api-set, not-searched
    resolved_path TEXT,                     -- where the file was found on disk
    resolved_id   INTEGER REFERENCES binaries(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS dependencies_binary ON dependencies(binary_id);
CREATE INDEX IF NOT EXISTS dependencies_resolved ON dependencies(resolved_id);

CREATE TABLE IF NOT EXISTS symbols (
    id        INTEGER PRIMARY KEY,
    binary_id INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    demangled TEXT,
    version   TEXT,
    address   INTEGER NOT NULL,
    size      INTEGER NOT NULL,
    kind      TEXT NOT NULL,                -- function, object, export, forwarder, tls, ...
    binding   TEXT NOT NULL,                -- global, weak, local, unique
    section   TEXT,
    exported  INTEGER NOT NULL,             -- visible to other binaries (or to the linker, for objects)
    ordinal   INTEGER,                      -- PE export ordinal
    forwarder TEXT                          -- PE forwarder, e.g. NTDLL.RtlAllocateHeap
);
CREATE INDEX IF NOT EXISTS symbols_binary ON symbols(binary_id);
CREATE INDEX IF NOT EXISTS symbols_binary_address ON symbols(binary_id, address);
CREATE INDEX IF NOT EXISTS symbols_binary_exported ON symbols(binary_id) WHERE exported = 1;
CREATE INDEX IF NOT EXISTS symbols_name ON symbols(name);

CREATE TABLE IF NOT EXISTS imports (
    id                 INTEGER PRIMARY KEY,
    binary_id          INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    library            TEXT,                -- PE DLL, Mach-O dylib, ELF version file (if known)
    name               TEXT NOT NULL,
    ordinal            INTEGER,
    version            TEXT,
    weak               INTEGER NOT NULL,
    delay              INTEGER NOT NULL,
    resolved_symbol_id INTEGER REFERENCES symbols(id) ON DELETE SET NULL,
    resolved_binary_id INTEGER REFERENCES binaries(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS imports_binary ON imports(binary_id);
CREATE INDEX IF NOT EXISTS imports_name ON imports(name);
CREATE INDEX IF NOT EXISTS imports_resolved_symbol ON imports(resolved_symbol_id);
CREATE INDEX IF NOT EXISTS imports_resolved_binary ON imports(resolved_binary_id);

-- Multi-target resolutions for architecture-independent VM binaries (e.g. a
-- Dalvik `.dex` linking to all ABI copies of `libfoo.so` in the same APK).
-- The scalar `dependencies.resolved_id` and `imports.resolved_binary_id` /
-- `resolved_symbol_id` keep the primary target for backward compatibility.
CREATE TABLE IF NOT EXISTS dep_targets (
    dep_id      INTEGER NOT NULL REFERENCES dependencies(id) ON DELETE CASCADE,
    resolved_id INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    PRIMARY KEY (dep_id, resolved_id)
);
CREATE INDEX IF NOT EXISTS dep_targets_resolved ON dep_targets(resolved_id);

CREATE TABLE IF NOT EXISTS import_targets (
    import_id          INTEGER NOT NULL REFERENCES imports(id) ON DELETE CASCADE,
    resolved_symbol_id INTEGER NOT NULL REFERENCES symbols(id) ON DELETE CASCADE,
    resolved_binary_id INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    PRIMARY KEY (import_id, resolved_symbol_id)
);
CREATE INDEX IF NOT EXISTS import_targets_symbol ON import_targets(resolved_symbol_id);
CREATE INDEX IF NOT EXISTS import_targets_binary ON import_targets(resolved_binary_id);

CREATE TABLE IF NOT EXISTS strings (
    binary_id   INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    address     INTEGER,
    file_offset INTEGER,
    encoding    TEXT NOT NULL,
    origin      TEXT NOT NULL,              -- section, resource path, .NET heap, import, ...
    section     TEXT NOT NULL,
    text        TEXT NOT NULL,
    xrefs       TEXT NOT NULL               -- "addr <sym+off>, ..." of code/data using it
);
CREATE INDEX IF NOT EXISTS strings_binary ON strings(binary_id);
-- (Strings decoded by running the code, kept with each function's code.)
CREATE INDEX IF NOT EXISTS strings_encoding ON strings(binary_id, encoding);

CREATE TABLE IF NOT EXISTS functions (
    id             INTEGER PRIMARY KEY,
    binary_id      INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    address        INTEGER NOT NULL,        -- section-relative in object files
    size           INTEGER NOT NULL,
    size_known     INTEGER NOT NULL,        -- 0: estimated (up to the next function)
    name           TEXT,                    -- NULL: known only by its address
    demangled      TEXT,
    section        TEXT NOT NULL,
    sources        TEXT NOT NULL,           -- symbol, export, entry, unwind, function-starts, call, stub
    exported       INTEGER NOT NULL,
    import_library TEXT,                    -- import stubs: the symbol they jump to
    import_name    TEXT,
    calls          INTEGER NOT NULL,        -- call instructions in the function
    callers        INTEGER NOT NULL,        -- call instructions in the same binary that call it
    source_file    TEXT,                    -- where it starts in the source (debug information)
    source_line    INTEGER,
    sig            INTEGER,                 -- hash of its code with addresses masked (NULL: too small)
    matched_name   TEXT,                    -- name of a function elsewhere with the same code
    matched_from   INTEGER,                 -- the binary that function is in
    analysis       TEXT,                    -- JSON: what the whole-program analysis found
                                            -- (args, ret, clobbers, noreturn)
    piece_of       INTEGER                  -- a piece of a function laid out in pieces
                                            -- (basic-block reordered): that function's id
);
CREATE INDEX IF NOT EXISTS functions_binary ON functions(binary_id, address);
CREATE INDEX IF NOT EXISTS functions_binary_matched ON functions(binary_id) WHERE matched_name IS NOT NULL;
CREATE INDEX IF NOT EXISTS functions_name ON functions(name);

CREATE TABLE IF NOT EXISTS calls (
    binary_id      INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    caller_id      INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
    site           INTEGER NOT NULL,        -- address of the call instruction
    target         INTEGER,                 -- called address (direct calls)
    callee_id      INTEGER REFERENCES functions(id) ON DELETE SET NULL,
    import_library TEXT,                    -- calls to an imported symbol (directly or by stub)
    import_name    TEXT,
    tail           INTEGER NOT NULL DEFAULT 0  -- 1: a jump to another function (tail call)
);
CREATE INDEX IF NOT EXISTS calls_caller ON calls(caller_id);
CREATE INDEX IF NOT EXISTS calls_callee ON calls(callee_id);
CREATE INDEX IF NOT EXISTS calls_import ON calls(binary_id, import_name);

-- Addresses of functions taken, not called: in code (`lea rdi, [rip+cmp]`
-- before `qsort`, a callback stored) or stored in data (tables of
-- functions, constructors).
CREATE TABLE IF NOT EXISTS refs (
    binary_id      INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    function_id    INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
    from_id        INTEGER REFERENCES functions(id) ON DELETE CASCADE,  -- NULL: stored in data
    site           INTEGER NOT NULL         -- the instruction, or where in data
);
CREATE INDEX IF NOT EXISTS refs_function ON refs(function_id);
CREATE INDEX IF NOT EXISTS refs_from ON refs(from_id);

-- Indirect calls resolved by whole-program analysis: C++ virtual calls
-- (`call [[this] + slot*ptr]`) and calls through struct function-pointer
-- fields / C method tables (`p->pMethods->xRead`). Rebuilt when analysis runs.
CREATE TABLE IF NOT EXISTS vcalls (
    binary_id      INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    caller_id      INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
    site           INTEGER NOT NULL,        -- address of the indirect call instruction (0 if unknown)
    callee_id      INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
    tail           INTEGER NOT NULL DEFAULT 0,
    via_class      TEXT,                    -- C++ class name (or struct name for callback fields)
    slot           INTEGER                  -- vtable slot index for C++ virtual calls; NULL for field callbacks
);
CREATE INDEX IF NOT EXISTS vcalls_binary ON vcalls(binary_id);
CREATE INDEX IF NOT EXISTS vcalls_caller ON vcalls(caller_id);
CREATE INDEX IF NOT EXISTS vcalls_callee ON vcalls(callee_id);

-- Convenience views.
CREATE VIEW IF NOT EXISTS links AS
    SELECT b.name AS binary, d.library, d.kind, d.lookup,
           r.name AS resolved_name, COALESCE(r.path, d.resolved_path) AS resolved_path
    FROM dependencies d
    JOIN binaries b ON b.id = d.binary_id
    LEFT JOIN binaries r ON r.id = d.resolved_id;

CREATE VIEW IF NOT EXISTS import_links AS
    SELECT b.name AS binary, i.library, i.name AS symbol, i.version,
           p.name AS provided_by, s.name AS provider_symbol, s.address AS provider_address
    FROM imports i
    JOIN binaries b ON b.id = i.binary_id
    LEFT JOIN binaries p ON p.id = i.resolved_binary_id
    LEFT JOIN symbols s ON s.id = i.resolved_symbol_id;

-- Classes, structs, unions, enums and typedefs, from debug information
-- (DWARF, PDB) and C++ RTTI.
CREATE TABLE IF NOT EXISTS types (
    id          INTEGER PRIMARY KEY,
    binary_id   INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,              -- class, struct, union, enum, typedef
    name        TEXT NOT NULL,              -- fully qualified
    size        INTEGER,
    source_file TEXT,
    source_line INTEGER,
    sources     TEXT NOT NULL,              -- dwarf, pdb, rtti
    underlying  TEXT,                       -- typedefs: the type; enums: the integer type
    header      TEXT NOT NULL,              -- e.g. "class a::B : public a::A"
    system      INTEGER NOT NULL,           -- standard library or runtime type
    members     INTEGER NOT NULL,
    vtables     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS types_binary ON types(binary_id, name);
CREATE INDEX IF NOT EXISTS types_name ON types(name);

CREATE TABLE IF NOT EXISTS type_members (
    type_id     INTEGER NOT NULL REFERENCES types(id) ON DELETE CASCADE,
    idx         INTEGER NOT NULL,
    kind        TEXT NOT NULL,              -- field, base, virtual base, vptr, method, static, enumerator
    name        TEXT NOT NULL,              -- for bases: the base class
    type        TEXT NOT NULL,              -- the member's type; methods: the signature
    offset      INTEGER,
    size        INTEGER,
    bit_offset  INTEGER,
    bit_size    INTEGER,
    value       INTEGER,                    -- enumerators
    flags       TEXT NOT NULL,              -- virtual, pure, static, private, protected, artificial
    slot        INTEGER                     -- virtual methods: vtable slot
);
CREATE INDEX IF NOT EXISTS type_members_type ON type_members(type_id);
CREATE INDEX IF NOT EXISTS type_members_name ON type_members(name);

-- The source files (units) that define a type so, where a name has two
-- definitions in the binary, and for the types that name one of those.
CREATE TABLE IF NOT EXISTS type_units (
    type_id     INTEGER NOT NULL REFERENCES types(id) ON DELETE CASCADE,
    unit        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS type_units_type ON type_units(type_id);

CREATE TABLE IF NOT EXISTS vtables (
    id            INTEGER PRIMARY KEY,
    type_id       INTEGER NOT NULL REFERENCES types(id) ON DELETE CASCADE,
    address       INTEGER NOT NULL,
    object_offset INTEGER NOT NULL,         -- where the pointer to it is in the object
    slots         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS vtables_type ON vtables(type_id);

CREATE TABLE IF NOT EXISTS vtable_slots (
    vtable_id   INTEGER NOT NULL REFERENCES vtables(id) ON DELETE CASCADE,
    slot        INTEGER NOT NULL,
    address     INTEGER NOT NULL,           -- 0: empty or imported
    function_id INTEGER REFERENCES functions(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS vtable_slots_vtable ON vtable_slots(vtable_id);
CREATE INDEX IF NOT EXISTS vtable_slots_function ON vtable_slots(function_id);

-- Global variables debug information describes.
CREATE TABLE IF NOT EXISTS debug_globals (
    binary_id   INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    address     INTEGER NOT NULL,
    name        TEXT NOT NULL,
    type        TEXT NOT NULL,              -- as C++ writes it
    size        INTEGER
);
CREATE INDEX IF NOT EXISTS debug_globals_binary ON debug_globals(binary_id, address);

CREATE VIEW IF NOT EXISTS call_graph AS
    SELECT b.name AS binary,
           COALESCE(f.name, 'sub_' || printf('%x', f.address)) AS caller,
           printf('%x', c.site) AS site,
           COALESCE(g.name, c.import_name, 'sub_' || printf('%x', c.target)) AS callee,
           c.import_library AS library
    FROM calls c
    JOIN binaries b ON b.id = c.binary_id
    JOIN functions f ON f.id = c.caller_id
    LEFT JOIN functions g ON g.id = c.callee_id;

-- What people add (`serve`, the MCP server): names for functions, comments,
-- bookmarks. Keyed by the binary's SHA-256, not its row, so they survive
-- removing and adding the binary again, and apply to copies of it.
CREATE TABLE IF NOT EXISTS user_names (
    binary_sha256 TEXT NOT NULL,
    address       INTEGER NOT NULL,
    name          TEXT NOT NULL,
    updated       TEXT NOT NULL,
    PRIMARY KEY (binary_sha256, address)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS comments (
    binary_sha256 TEXT NOT NULL,
    address       INTEGER NOT NULL,
    scope         TEXT NOT NULL,             -- 'function' (about the function at address) or 'line'
    text          TEXT NOT NULL,
    updated       TEXT NOT NULL,
    PRIMARY KEY (binary_sha256, address, scope)
) WITHOUT ROWID;

-- What people tell the decompiler: a prototype for a function (which
-- names it too), names and types of a function's variables (`var_18`,
-- `rbx`), and C declarations for the whole project (structs, unions,
-- enums, typedefs, prototypes of functions by name).
-- Names given to a library's imports, for every binary importing them,
-- whether or not the library is in the project (`msjet35.dll` `#101`: a
-- library that exports only ordinals). `import` as the imports table
-- writes it: `#101` or a name.
CREATE TABLE IF NOT EXISTS user_import_names (
    library       TEXT NOT NULL COLLATE NOCASE,
    import        TEXT NOT NULL,
    name          TEXT NOT NULL,
    updated       TEXT NOT NULL,
    PRIMARY KEY (library, import)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS user_prototypes (
    binary_sha256 TEXT NOT NULL,
    address       INTEGER NOT NULL,
    decl          TEXT NOT NULL,             -- e.g. int parse(const char *s, struct cfg *c)
    updated       TEXT NOT NULL,
    PRIMARY KEY (binary_sha256, address)
) WITHOUT ROWID;

-- Structs recovered from how the whole program uses its pointers (`db
-- analyze`): the declarations, and the parameters and results of them, as
-- JSON (see decompile::structs::Recovered).
CREATE TABLE IF NOT EXISTS recovered_structs (
    binary_id INTEGER PRIMARY KEY REFERENCES binaries(id) ON DELETE CASCADE,
    data      TEXT NOT NULL
);

-- Directories of header files (see cheaders): how each is read (JSON:
-- dir, recursive, files, preset, defines, undefines, include_dirs), how
-- it went (JSON: the command line, predefined macros, files and their
-- sha256, counts, problems), and the preprocessed text the decompiler
-- reads.
CREATE TABLE IF NOT EXISTS header_sets (
    id      INTEGER PRIMARY KEY,
    dir     TEXT NOT NULL,
    config  TEXT NOT NULL,
    report  TEXT,
    text    TEXT,
    parsed  TEXT
);

-- Their declarations: as the decompiler reads them and as written, where.
CREATE TABLE IF NOT EXISTS header_decls (
    set_id  INTEGER NOT NULL REFERENCES header_sets(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL,                  -- function, struct, union, enum, typedef, macro
    name    TEXT NOT NULL,
    decl    TEXT NOT NULL,
    source  TEXT,
    file    TEXT,
    line    INTEGER
);
CREATE INDEX IF NOT EXISTS header_decls_name ON header_decls(name);

-- Names people give recovered structs, by the pointer each is named after
-- (its anchor: `p1234.0`, the first parameter of the function at 0x1234).
CREATE TABLE IF NOT EXISTS struct_names (
    binary_sha256 TEXT NOT NULL,
    anchor        TEXT NOT NULL,
    name          TEXT NOT NULL,
    updated       TEXT NOT NULL,
    PRIMARY KEY (binary_sha256, anchor)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS user_variables (
    binary_sha256 TEXT NOT NULL,
    address       INTEGER NOT NULL,          -- the function
    var           TEXT NOT NULL,             -- as the decompiler names it: var_18, arg_8, rbx
    name          TEXT,
    type          TEXT,                      -- as C writes it: struct node*
    updated       TEXT NOT NULL,
    PRIMARY KEY (binary_sha256, address, var)
) WITHOUT ROWID;

-- Jump tables as people say they are (`db switch`): by the address of the
-- jump through the table, how many entries it has, or its targets outright
-- (hexadecimal, comma-separated).
CREATE TABLE IF NOT EXISTS user_jump_tables (
    binary_sha256 TEXT NOT NULL,
    address       INTEGER NOT NULL,
    count         INTEGER,
    targets       TEXT,
    updated       TEXT NOT NULL,
    PRIMARY KEY (binary_sha256, address)
) WITHOUT ROWID;

-- What the user said about a binary's code (`db define`, MCP
-- `define_code`): a function starts at `address` (kind 'function'), or the
-- bytes from `address` to `end` are data (kind 'data'). Kept by the
-- binary's bytes, like the other annotations, so adding it again keeps it.
-- Where the libraries the binaries need are looked for besides the
-- system's places (they often aren't installed): folders given (`lib`),
-- and a copy of another machine's files (`sysroot`).
CREATE TABLE IF NOT EXISTS lib_paths (
    path  TEXT NOT NULL,
    kind  TEXT NOT NULL,                    -- lib, sysroot
    added TEXT NOT NULL,
    PRIMARY KEY (path, kind)
);

CREATE TABLE IF NOT EXISTS user_code (
    binary_sha256 TEXT NOT NULL,
    address       INTEGER NOT NULL,
    kind          TEXT NOT NULL,            -- function, data
    end_address   INTEGER,                  -- data: where it ends (exclusive)
    updated       TEXT NOT NULL,
    PRIMARY KEY (binary_sha256, address)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS user_declarations (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    text          TEXT NOT NULL,
    updated       TEXT NOT NULL
);

-- Changes to what the decompiler is told whose analysis hasn't run again
-- yet (it waits while `meta.analysis_hold` is 1, for a batch of changes).
CREATE TABLE IF NOT EXISTS analysis_pending (
    id            INTEGER PRIMARY KEY,
    binary_id     INTEGER REFERENCES binaries(id) ON DELETE CASCADE, -- NULL: every binary
    address       INTEGER,                   -- the function changed (NULL: none in particular)
    kind          TEXT NOT NULL,             -- prototype, variable, declarations, full
    old           TEXT,                      -- declarations: the text before the change
    added         TEXT NOT NULL
);

-- Each run of the whole-program analysis: when, by which rsobjdump, full or
-- an update, what asked for it, what it covered and how long it took.
CREATE TABLE IF NOT EXISTS analysis_runs (
    id               INTEGER PRIMARY KEY,
    binary_id        INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    at               TEXT NOT NULL,            -- local time, YYYY-MM-DD HH:MM:SS
    rsobjdump        TEXT NOT NULL,            -- the version line: 0.1.216 (commit, time)
    analysis_version TEXT NOT NULL,
    kind             TEXT NOT NULL,            -- full, update
    why              TEXT NOT NULL,            -- added, db analyze, changes: ..., headers changed, ...
    full_because     TEXT,                     -- an update that ran in full: why
    functions        INTEGER NOT NULL,         -- functions with a summary afterwards
    changed          INTEGER,                  -- an update: the functions worked out again
    structs          INTEGER NOT NULL,
    seconds          REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS analysis_runs_binary ON analysis_runs(binary_id);

CREATE TABLE IF NOT EXISTS bookmarks (
    id            INTEGER PRIMARY KEY,
    binary_sha256 TEXT NOT NULL,
    address       INTEGER,                   -- NULL: the binary itself
    note          TEXT NOT NULL DEFAULT '',
    created       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS bookmarks_place ON bookmarks(binary_sha256, address);

-- What runs executed (`db coverage`: a drcov file, a list of addresses),
-- by the binary's content: blocks (address, bytes; 0 for one address) and
-- how many times they ran, in named sets.
CREATE TABLE IF NOT EXISTS coverage (
    id            INTEGER PRIMARY KEY,
    binary_sha256 TEXT NOT NULL,
    name          TEXT NOT NULL,
    address       INTEGER NOT NULL,
    size          INTEGER NOT NULL DEFAULT 0,
    hits          INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS coverage_place ON coverage(binary_sha256, address);
CREATE TABLE IF NOT EXISTS coverage_sets (
    binary_sha256 TEXT NOT NULL,
    name          TEXT NOT NULL,
    format        TEXT NOT NULL,
    blocks        INTEGER NOT NULL,
    created       TEXT NOT NULL,
    PRIMARY KEY (binary_sha256, name)
);

-- Libraries a binary was built with, from language metadata (Go modules,
-- Rust crates).
CREATE TABLE IF NOT EXISTS built_with (
    binary_id INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    version   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS built_with_binary ON built_with(binary_id);
CREATE INDEX IF NOT EXISTS built_with_name ON built_with(name);

-- How a binary was built: compiler, options, linker, C runtime, ... Each
-- fact either recorded in the binary or its debug information (certain =
-- 1) or inferred from its code (0), and where it came from.
CREATE TABLE IF NOT EXISTS build_facts (
    binary_id INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
    idx       INTEGER NOT NULL,
    what      TEXT NOT NULL,                -- compiler, options, optimization, linker, ...
    value     TEXT NOT NULL,
    certain   INTEGER NOT NULL,
    source    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS build_facts_binary ON build_facts(binary_id);

-- What functions do, from the APIs they call (directly or through the
-- functions they call, in any binary of the project); computed when
-- linking.
CREATE TABLE IF NOT EXISTS function_tags (
    function_id INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
    tag         TEXT NOT NULL,              -- e.g. network, file-write, process-create
    direct      INTEGER NOT NULL,           -- 2: is such an API, 1: calls one, 0: reaches one through others
    apis        TEXT NOT NULL               -- some of the APIs, comma-separated
);
CREATE INDEX IF NOT EXISTS function_tags_function ON function_tags(function_id);
CREATE INDEX IF NOT EXISTS function_tags_tag ON function_tags(tag);

-- Functions that use known constants (AES's tables, SHA-2's numbers, CRC
-- tables, the base64 alphabet), found when the functions are.
CREATE TABLE IF NOT EXISTS function_consts (
    function_id INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
    algo        TEXT NOT NULL,              -- e.g. aes, sha256, crc32
    kind        TEXT NOT NULL,              -- crypto, checksum, encoding, compression
    what        TEXT NOT NULL,              -- the constant: AES Te0, SHA-256 round constants
    address     INTEGER NOT NULL            -- where the table is (the function, for immediates)
);
CREATE INDEX IF NOT EXISTS function_consts_function ON function_consts(function_id);

-- Files of known constants the project keeps (`db PROJECT consts add
-- FILE`, the form of `src/consts.txt`): read after the built-in set when
-- functions are found and when one is added or removed.
CREATE TABLE IF NOT EXISTS const_sets (
    id    INTEGER PRIMARY KEY,
    path  TEXT NOT NULL,                    -- where it was read from
    text  TEXT NOT NULL,                    -- the whole file
    added TEXT NOT NULL
);

-- The binaries themselves, when the project keeps them (`db add --embed`,
-- `db PROJECT embed`): each file's bytes (an archive member's), zlib
-- compressed, by SHA-256. Read when the file isn't on this computer;
-- `db PROJECT extract` writes the original back.
CREATE TABLE IF NOT EXISTS binary_files (
    sha256 TEXT PRIMARY KEY,
    size   INTEGER NOT NULL,                -- before compression
    data   BLOB NOT NULL
);

-- Disassembly and decompiled code as shown (the API's JSON), kept so a
-- function shows without being worked out again. `stamp`: the program
-- that made it and the project's `generation` then; any other stamp is
-- out of date (worked out again when next asked for).
CREATE TABLE IF NOT EXISTS code_cache (
    function_id INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,              -- decompile, disasm-intel, disasm-att
    stamp       TEXT NOT NULL,
    body        TEXT NOT NULL,
    PRIMARY KEY (function_id, kind)
);

-- Runtime facts explicitly recorded from a live debugger session (GDB RSP or
-- WinDbg). Never mixed silently with static analysis: every row keeps its
-- `source` (`gdb`, `windbg`, `manual`) and `kind` (`breakpoint_regs`,
-- `indirect_call`, `memory_value`, `crash_stack`, `module`).
CREATE TABLE IF NOT EXISTS debugger_facts (
    id             INTEGER PRIMARY KEY,
    binary_sha256  TEXT NOT NULL,
    kind           TEXT NOT NULL,
    address        INTEGER,
    target_address INTEGER,
    value          TEXT NOT NULL DEFAULT '',
    source         TEXT NOT NULL,
    note           TEXT NOT NULL DEFAULT '',
    recorded_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_debugger_facts_bin ON debugger_facts(binary_sha256, kind, address);

-- The project's generation: one more with every change to what the
-- decompiler is told or knows that may touch any function's code (the
-- headers), so kept code is known to be out of date. Changes that touch
-- some functions drop theirs (below, and `db/kept.rs`).
INSERT OR IGNORE INTO meta(key, value) VALUES ('generation', '0');
CREATE TRIGGER IF NOT EXISTS gen_header_sets_i AFTER INSERT ON header_sets BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_header_sets_u AFTER UPDATE ON header_sets BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_header_sets_d AFTER DELETE ON header_sets BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_header_decls_i AFTER INSERT ON header_decls BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_header_decls_u AFTER UPDATE ON header_decls BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_header_decls_d AFTER DELETE ON header_decls BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
-- (These made all kept code out of date: a binary added, removed or
-- changed, structs recovered, declarations, struct names.)
DROP TRIGGER IF EXISTS gen_binaries_i;
DROP TRIGGER IF EXISTS gen_binaries_d;
DROP TRIGGER IF EXISTS gen_binaries_u;
DROP TRIGGER IF EXISTS gen_recovered_i;
DROP TRIGGER IF EXISTS gen_recovered_u;
DROP TRIGGER IF EXISTS gen_recovered_d;
DROP TRIGGER IF EXISTS gen_user_declarations_i;
DROP TRIGGER IF EXISTS gen_user_declarations_u;
DROP TRIGGER IF EXISTS gen_user_declarations_d;
DROP TRIGGER IF EXISTS gen_struct_names_i;
DROP TRIGGER IF EXISTS gen_struct_names_u;
DROP TRIGGER IF EXISTS gen_struct_names_d;
-- The declarations, structs recovered and their names: the program drops
-- the kept code that uses what changed (`targeted` is set meanwhile);
-- changed otherwise (with `sql`), all of it is out of date.
CREATE TRIGGER IF NOT EXISTS gen_any_recovered_i AFTER INSERT ON recovered_structs WHEN NOT EXISTS (SELECT 1 FROM meta WHERE key = 'targeted') BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_any_recovered_u AFTER UPDATE ON recovered_structs WHEN NOT EXISTS (SELECT 1 FROM meta WHERE key = 'targeted') BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_any_user_declarations_i AFTER INSERT ON user_declarations WHEN NOT EXISTS (SELECT 1 FROM meta WHERE key = 'targeted') BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_any_user_declarations_u AFTER UPDATE ON user_declarations WHEN NOT EXISTS (SELECT 1 FROM meta WHERE key = 'targeted') BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_any_user_declarations_d AFTER DELETE ON user_declarations WHEN NOT EXISTS (SELECT 1 FROM meta WHERE key = 'targeted') BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_any_struct_names_i AFTER INSERT ON struct_names WHEN NOT EXISTS (SELECT 1 FROM meta WHERE key = 'targeted') BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_any_struct_names_u AFTER UPDATE ON struct_names WHEN NOT EXISTS (SELECT 1 FROM meta WHERE key = 'targeted') BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
CREATE TRIGGER IF NOT EXISTS gen_any_struct_names_d AFTER DELETE ON struct_names WHEN NOT EXISTS (SELECT 1 FROM meta WHERE key = 'targeted') BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'; END;
-- An import resolved to another binary's symbol, or no longer (a binary
-- added or removed, linked again): the code of the functions that call
-- it (what they show of it). Removing a binary sets its importers'
-- resolutions to NULL, which runs this too.
CREATE TRIGGER IF NOT EXISTS cc_imports_u AFTER UPDATE OF resolved_symbol_id, resolved_binary_id ON imports
    WHEN OLD.resolved_symbol_id IS NOT NEW.resolved_symbol_id OR OLD.resolved_binary_id IS NOT NEW.resolved_binary_id BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT caller_id FROM calls WHERE binary_id = NEW.binary_id AND import_name = NEW.name);
END;
CREATE INDEX IF NOT EXISTS symbols_address ON symbols(binary_id, address);

-- Changes that touch some functions' code: theirs dropped, the rest kept.
-- (These replaced triggers that made all of it out of date.)
DROP TRIGGER IF EXISTS gen_functions_u;
DROP TRIGGER IF EXISTS gen_user_names_i;
DROP TRIGGER IF EXISTS gen_user_names_u;
DROP TRIGGER IF EXISTS gen_user_names_d;
DROP TRIGGER IF EXISTS gen_comments_i;
DROP TRIGGER IF EXISTS gen_comments_u;
DROP TRIGGER IF EXISTS gen_comments_d;
DROP TRIGGER IF EXISTS gen_user_prototypes_i;
DROP TRIGGER IF EXISTS gen_user_prototypes_u;
DROP TRIGGER IF EXISTS gen_user_prototypes_d;
DROP TRIGGER IF EXISTS gen_user_variables_i;
DROP TRIGGER IF EXISTS gen_user_variables_u;
DROP TRIGGER IF EXISTS gen_user_variables_d;
DROP TRIGGER IF EXISTS gen_user_jump_tables_i;
DROP TRIGGER IF EXISTS gen_user_jump_tables_u;
DROP TRIGGER IF EXISTS gen_user_jump_tables_d;
-- The functions at or around an address of a file (by its SHA-256).
CREATE VIEW IF NOT EXISTS functions_by_sha AS
    SELECT f.id, f.address, f.size, b.sha256 FROM functions f JOIN binaries b ON b.id = f.binary_id;
-- A function's analysis or names changed: its code, and that of the
-- functions that call it or take its address (what they show of it),
-- in other binaries too when an exported one's name changed.
-- (Not when only which function a piece is of, or the count of calls,
-- changed: what the code shows is the same.)
DROP TRIGGER IF EXISTS cc_functions_u;
DROP TRIGGER IF EXISTS cc_functions2_u;
CREATE TRIGGER IF NOT EXISTS cc_functions3_u AFTER UPDATE ON functions
WHEN (NEW.piece_of IS OLD.piece_of AND NEW.calls IS OLD.calls)
     OR NEW.name IS NOT OLD.name OR NEW.analysis IS NOT OLD.analysis
     OR NEW.matched_name IS NOT OLD.matched_name OR NEW.demangled IS NOT OLD.demangled
     OR NEW.size IS NOT OLD.size OR NEW.address IS NOT OLD.address
BEGIN
    DELETE FROM code_cache WHERE function_id = NEW.id
        OR function_id IN (SELECT caller_id FROM calls WHERE callee_id = NEW.id)
        OR function_id IN (SELECT from_id FROM refs WHERE function_id = NEW.id AND from_id IS NOT NULL)
        OR (NEW.exported = 1 AND (NEW.name IS NOT OLD.name OR NEW.matched_name IS NOT OLD.matched_name) AND function_id IN (
            SELECT c.caller_id FROM symbols s JOIN imports i ON i.resolved_symbol_id = s.id
            JOIN calls c ON c.binary_id = i.binary_id AND c.import_name = i.name
            WHERE s.binary_id = NEW.binary_id AND s.address = NEW.address AND s.exported = 1));
END;
-- A name given: the function's code and its callers'; an exported one's
-- callers in other binaries too (through imports resolved to it).
DROP TRIGGER IF EXISTS cc_user_names_i;
DROP TRIGGER IF EXISTS cc_user_names_u;
DROP TRIGGER IF EXISTS cc_user_names_d;
CREATE TRIGGER IF NOT EXISTS cc_user_names2_i AFTER INSERT ON user_names BEGIN
    DELETE FROM code_cache WHERE function_id IN (
        SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address
        UNION SELECT c.caller_id FROM calls c JOIN functions_by_sha f ON f.id = c.callee_id WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address
        UNION SELECT r.from_id FROM refs r JOIN functions_by_sha f ON f.id = r.function_id WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address);
    DELETE FROM code_cache WHERE function_id IN (
        SELECT c.caller_id FROM binaries b JOIN symbols s ON s.binary_id = b.id AND s.address = NEW.address AND s.exported = 1
        JOIN imports i ON i.resolved_symbol_id = s.id JOIN calls c ON c.binary_id = i.binary_id AND c.import_name = i.name
        WHERE b.sha256 = NEW.binary_sha256);
END;
CREATE TRIGGER IF NOT EXISTS cc_user_names2_u AFTER UPDATE ON user_names BEGIN
    DELETE FROM code_cache WHERE function_id IN (
        SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address
        UNION SELECT c.caller_id FROM calls c JOIN functions_by_sha f ON f.id = c.callee_id WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address
        UNION SELECT r.from_id FROM refs r JOIN functions_by_sha f ON f.id = r.function_id WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address);
    DELETE FROM code_cache WHERE function_id IN (
        SELECT c.caller_id FROM binaries b JOIN symbols s ON s.binary_id = b.id AND s.address = NEW.address AND s.exported = 1
        JOIN imports i ON i.resolved_symbol_id = s.id JOIN calls c ON c.binary_id = i.binary_id AND c.import_name = i.name
        WHERE b.sha256 = NEW.binary_sha256);
END;
CREATE TRIGGER IF NOT EXISTS cc_user_names2_d AFTER DELETE ON user_names BEGIN
    DELETE FROM code_cache WHERE function_id IN (
        SELECT f.id FROM functions_by_sha f WHERE f.sha256 = OLD.binary_sha256 AND f.address = OLD.address
        UNION SELECT c.caller_id FROM calls c JOIN functions_by_sha f ON f.id = c.callee_id WHERE f.sha256 = OLD.binary_sha256 AND f.address = OLD.address
        UNION SELECT r.from_id FROM refs r JOIN functions_by_sha f ON f.id = r.function_id WHERE f.sha256 = OLD.binary_sha256 AND f.address = OLD.address);
    DELETE FROM code_cache WHERE function_id IN (
        SELECT c.caller_id FROM binaries b JOIN symbols s ON s.binary_id = b.id AND s.address = OLD.address AND s.exported = 1
        JOIN imports i ON i.resolved_symbol_id = s.id JOIN calls c ON c.binary_id = i.binary_id AND c.import_name = i.name
        WHERE b.sha256 = OLD.binary_sha256);
END;
-- A comment, a variable or a jump table given: the code of the function it is in.
CREATE TRIGGER IF NOT EXISTS cc_comments_i AFTER INSERT ON comments BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256
        AND f.address <= NEW.address AND NEW.address < f.address + MAX(f.size, 1));
END;
CREATE TRIGGER IF NOT EXISTS cc_comments_u AFTER UPDATE ON comments BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256
        AND f.address <= NEW.address AND NEW.address < f.address + MAX(f.size, 1));
END;
CREATE TRIGGER IF NOT EXISTS cc_comments_d AFTER DELETE ON comments BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT f.id FROM functions_by_sha f WHERE f.sha256 = OLD.binary_sha256
        AND f.address <= OLD.address AND OLD.address < f.address + MAX(f.size, 1));
END;
CREATE TRIGGER IF NOT EXISTS cc_user_variables_i AFTER INSERT ON user_variables BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256
        AND f.address <= NEW.address AND NEW.address < f.address + MAX(f.size, 1));
END;
CREATE TRIGGER IF NOT EXISTS cc_user_variables_u AFTER UPDATE ON user_variables BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256
        AND f.address <= NEW.address AND NEW.address < f.address + MAX(f.size, 1));
END;
CREATE TRIGGER IF NOT EXISTS cc_user_variables_d AFTER DELETE ON user_variables BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT f.id FROM functions_by_sha f WHERE f.sha256 = OLD.binary_sha256
        AND f.address <= OLD.address AND OLD.address < f.address + MAX(f.size, 1));
END;
CREATE TRIGGER IF NOT EXISTS cc_user_jump_tables_i AFTER INSERT ON user_jump_tables BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256
        AND f.address <= NEW.address AND NEW.address < f.address + MAX(f.size, 1));
END;
CREATE TRIGGER IF NOT EXISTS cc_user_jump_tables_u AFTER UPDATE ON user_jump_tables BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256
        AND f.address <= NEW.address AND NEW.address < f.address + MAX(f.size, 1));
END;
CREATE TRIGGER IF NOT EXISTS cc_user_jump_tables_d AFTER DELETE ON user_jump_tables BEGIN
    DELETE FROM code_cache WHERE function_id IN (SELECT f.id FROM functions_by_sha f WHERE f.sha256 = OLD.binary_sha256
        AND f.address <= OLD.address AND OLD.address < f.address + MAX(f.size, 1));
END;
-- A prototype given: the function's code and its callers' (the analysis
-- that runs again drops those whose results change).
CREATE TRIGGER IF NOT EXISTS cc_user_prototypes_i AFTER INSERT ON user_prototypes BEGIN
    DELETE FROM code_cache WHERE function_id IN (
        SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address
        UNION SELECT c.caller_id FROM calls c JOIN functions_by_sha f ON f.id = c.callee_id WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address);
END;
CREATE TRIGGER IF NOT EXISTS cc_user_prototypes_u AFTER UPDATE ON user_prototypes BEGIN
    DELETE FROM code_cache WHERE function_id IN (
        SELECT f.id FROM functions_by_sha f WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address
        UNION SELECT c.caller_id FROM calls c JOIN functions_by_sha f ON f.id = c.callee_id WHERE f.sha256 = NEW.binary_sha256 AND f.address = NEW.address);
END;
CREATE TRIGGER IF NOT EXISTS cc_user_prototypes_d AFTER DELETE ON user_prototypes BEGIN
    DELETE FROM code_cache WHERE function_id IN (
        SELECT f.id FROM functions_by_sha f WHERE f.sha256 = OLD.binary_sha256 AND f.address = OLD.address
        UNION SELECT c.caller_id FROM calls c JOIN functions_by_sha f ON f.id = c.callee_id WHERE f.sha256 = OLD.binary_sha256 AND f.address = OLD.address);
END;

-- An import named: the kept code of the functions calling it, in every
-- binary importing it.
CREATE TRIGGER IF NOT EXISTS cc_user_import_names_i AFTER INSERT ON user_import_names BEGIN
    DELETE FROM code_cache WHERE function_id IN (
        SELECT caller_id FROM calls WHERE import_library = NEW.library COLLATE NOCASE AND import_name = NEW.import);
END;
CREATE TRIGGER IF NOT EXISTS cc_user_import_names_u AFTER UPDATE ON user_import_names BEGIN
    DELETE FROM code_cache WHERE function_id IN (
        SELECT caller_id FROM calls WHERE import_library = NEW.library COLLATE NOCASE AND import_name = NEW.import);
END;
CREATE TRIGGER IF NOT EXISTS cc_user_import_names_d AFTER DELETE ON user_import_names BEGIN
    DELETE FROM code_cache WHERE function_id IN (
        SELECT caller_id FROM calls WHERE import_library = OLD.library COLLATE NOCASE AND import_name = OLD.import);
END;

-- What a binary's decompiler is set up from (names, the analysis's facts,
-- prototypes, declarations, structs, libraries...): one more with every
-- change to it, so a server keeping a binary's decompiler set up between
-- requests knows when to set it up again (`serve::session`). Not the
-- tables written with these (calls, refs, members, slots, tags), nor
-- what is read for each function as it is shown (comments, kept code,
-- strings). Since change 460.
INSERT OR IGNORE INTO meta(key, value) VALUES ('inputs', '0');
CREATE TRIGGER IF NOT EXISTS inp_binaries_i AFTER INSERT ON binaries BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_binaries_u AFTER UPDATE ON binaries BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_binaries_d AFTER DELETE ON binaries BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_sections_i AFTER INSERT ON sections BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_sections_u AFTER UPDATE ON sections BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_sections_d AFTER DELETE ON sections BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_dependencies_i AFTER INSERT ON dependencies BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_dependencies_u AFTER UPDATE ON dependencies BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_dependencies_d AFTER DELETE ON dependencies BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_symbols_i AFTER INSERT ON symbols BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_symbols_u AFTER UPDATE ON symbols BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_symbols_d AFTER DELETE ON symbols BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_imports_i AFTER INSERT ON imports BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_imports_u AFTER UPDATE ON imports BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_imports_d AFTER DELETE ON imports BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_functions_i AFTER INSERT ON functions BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_functions_u AFTER UPDATE ON functions BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_functions_d AFTER DELETE ON functions BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_types_i AFTER INSERT ON types BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_types_u AFTER UPDATE ON types BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_types_d AFTER DELETE ON types BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_vtables_i AFTER INSERT ON vtables BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_vtables_u AFTER UPDATE ON vtables BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_vtables_d AFTER DELETE ON vtables BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_debug_globals_i AFTER INSERT ON debug_globals BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_debug_globals_u AFTER UPDATE ON debug_globals BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_debug_globals_d AFTER DELETE ON debug_globals BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_import_names_i AFTER INSERT ON user_import_names BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_import_names_u AFTER UPDATE ON user_import_names BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_import_names_d AFTER DELETE ON user_import_names BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_prototypes_i AFTER INSERT ON user_prototypes BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_prototypes_u AFTER UPDATE ON user_prototypes BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_prototypes_d AFTER DELETE ON user_prototypes BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_recovered_structs_i AFTER INSERT ON recovered_structs BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_recovered_structs_u AFTER UPDATE ON recovered_structs BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_recovered_structs_d AFTER DELETE ON recovered_structs BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_header_sets_i AFTER INSERT ON header_sets BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_header_sets_u AFTER UPDATE ON header_sets BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_header_sets_d AFTER DELETE ON header_sets BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_header_decls_i AFTER INSERT ON header_decls BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_header_decls_u AFTER UPDATE ON header_decls BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_header_decls_d AFTER DELETE ON header_decls BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_struct_names_i AFTER INSERT ON struct_names BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_struct_names_u AFTER UPDATE ON struct_names BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_struct_names_d AFTER DELETE ON struct_names BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_variables_i AFTER INSERT ON user_variables BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_variables_u AFTER UPDATE ON user_variables BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_variables_d AFTER DELETE ON user_variables BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_jump_tables_i AFTER INSERT ON user_jump_tables BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_jump_tables_u AFTER UPDATE ON user_jump_tables BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_jump_tables_d AFTER DELETE ON user_jump_tables BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_lib_paths_i AFTER INSERT ON lib_paths BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_lib_paths_u AFTER UPDATE ON lib_paths BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_lib_paths_d AFTER DELETE ON lib_paths BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_code_i AFTER INSERT ON user_code BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_code_u AFTER UPDATE ON user_code BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_code_d AFTER DELETE ON user_code BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_declarations_i AFTER INSERT ON user_declarations BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_declarations_u AFTER UPDATE ON user_declarations BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_user_declarations_d AFTER DELETE ON user_declarations BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_analysis_runs_i AFTER INSERT ON analysis_runs BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_analysis_runs_u AFTER UPDATE ON analysis_runs BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_analysis_runs_d AFTER DELETE ON analysis_runs BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_built_with_i AFTER INSERT ON built_with BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_built_with_u AFTER UPDATE ON built_with BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_built_with_d AFTER DELETE ON built_with BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_build_facts_i AFTER INSERT ON build_facts BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_build_facts_u AFTER UPDATE ON build_facts BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_build_facts_d AFTER DELETE ON build_facts BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_binary_files_i AFTER INSERT ON binary_files BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_binary_files_u AFTER UPDATE ON binary_files BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;
CREATE TRIGGER IF NOT EXISTS inp_binary_files_d AFTER DELETE ON binary_files BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'inputs'; END;

-- Names given (`user_names`): their own count, not `inputs`: a kept
-- decompiler reads its names again and keeps the rest (`serve::session`;
-- since change 464; they had made it set everything up again).
DROP TRIGGER IF EXISTS inp_user_names_i;
DROP TRIGGER IF EXISTS inp_user_names_u;
DROP TRIGGER IF EXISTS inp_user_names_d;
INSERT OR IGNORE INTO meta(key, value) VALUES ('names', '0');
CREATE TRIGGER IF NOT EXISTS nam_user_names_i AFTER INSERT ON user_names BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'names'; END;
CREATE TRIGGER IF NOT EXISTS nam_user_names_u AFTER UPDATE ON user_names BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'names'; END;
CREATE TRIGGER IF NOT EXISTS nam_user_names_d AFTER DELETE ON user_names BEGIN UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'names'; END;
