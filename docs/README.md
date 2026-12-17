# How Kire works

These documents explain the program from the inside: what it is for,
how a binary goes through it, what it keeps, and how what it learns
about one function reaches the others. The [user guide](guide/README.md)
has every command and option; these are the reader's and the developer's
guide.

| Document | For | What it covers |
|---|---|---|
| [Getting started](getting-started.md) | new users | Building, a first look at a program, a project, the viewer, connecting an AI over MCP, what a project keeps, how to report what you find |
| [What works and what doesn't yet](status.md) | new users, anyone | Formats, architectures, the decompiler's strong and weak points, packers and self-extractors, the latest measures and where it is going |
| [Overview](overview.md) | anyone, managers | What the program does, its parts, how it is measured and how well it does |
| [Architecture](architecture.md) | developers | The flow from a file to output: the objdump side, the project database, the decompiler's pipeline, the viewer, API and MCP; every source module placed |
| [Data](data.md) | developers | The main data structures (the loaded binary, functions, the IR, summaries, pointer facts, recovered structs) and the project database's tables |
| [Propagation](propagation.md) | developers | How information moves: the whole-program analysis, prototypes and types, structs, names, behaviour tags, and what happens when a user changes something |
| [Setting up the tests and measures](test-setup.md) | developers | What to install for the tests, the corpus, the hold-out, MSVC, FreeBSD, Lua and WebAssembly, and how each is run |
| [Measuring](measuring.md) | developers | The tools that say how good the output is: check-decompiler, recompile, side by side (difftest), the corpus and the hold-out set |
| [Switches](switches.md) | developers | Every `KIRE_*` environment variable: settings, the switches that turn one feature off for A/B measuring, and debug output |
| [HTTP API](api.md) | users, developers | Every `/api/...` endpoint served by `kire db PROJECT serve` |

Where it is going: [What works](status.md) (the themes and latest
figures, beside what works).

Where these documents name a function or a type (`passes::stack`,
`Summary`), it is the name in `src/`; where they give a figure, it is
from the measurement named with it, and status.md has the latest.
