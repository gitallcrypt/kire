# Types

Types, structs and classes from debug information, C++ RTTI and the whole program. Part of the [user guide](README.md).

## Types

`--types` describes the types in a file: classes, structs, unions, enums
and typedefs, with their size, where they are declared, and their members
at their offsets. C++ classes also get their base classes, methods (with
the vtable slot of each virtual one) and vtables. Like `--functions`, it is
not an objdump option. Types come from:

| Found in | What it gives |
|---|---|
| `dwarf` | DWARF debug information, in the binary or in a separate debug file: every type, with layout, bit fields, methods and where it is declared |
| `pdb` | A PDB file (see [Debug files](debug-files.md#debug-files)): the same, from MSVC and clang-cl builds |
| `rtti` | C++ run-time type information, which compilers emit for every class with virtual functions, even in stripped binaries without debug files. It names the class and its base classes, and leads to the vtables. Both ABIs are read: MSVC (PE) and Itanium (GCC and clang on Linux and the like, 64-bit and 32-bit) |

When a type is described more than once, the descriptions are merged:
debug information gives the layout, and RTTI adds the vtables. Each vtable
slot is a function, so `--functions` and the project database also find
virtual functions through them.

A virtual base has no fixed place in a class: debug information only says
how to find it at run time. Where a complete object of the class has it
is in the binary, though, and RTTI leads there. For GCC and Clang it is
the offset kept in the class's vtable. For MSVC it is the vtable of the
base that lies past the non-virtual part. So `--types` shows it (`16
zoo::Animal (virtual base)`), and the decompiler shows a local of the
class as `b.base_Animal.legs_` rather than bytes by offset. `--types-cpp`
says the offset is the one in a complete object, and calls MSVC's gap
before a virtual base "padding, or a vtordisp".

```
$ kire --types='zoo::Dog' zoo

Types: 1

class zoo::Dog : public zoo::Animal, public zoo::Named  // 48 bytes, zoo.cpp:71, dwarf,rtti
       0    32  zoo::Animal (base)
      32     8  zoo::Named (base)
      40     4  int tricks
         Dog()
         virtual const char* sound() const  [slot 3]
         virtual const char* name() const  [slot 4]
  vtable at 0000000000003c50 (object offset 0): 5 slots
    [0] 129a
    ...
  vtable at 0000000000003c88 (object offset 32): 3 slots
    [0] 1262
    ...
```

The two columns are the offset and the size in bytes (`3:2` and `4b` for
a bit field at bit 2 of byte 3, 4 bits wide). A class has one vtable for
each base that has its own vtable pointer; `object offset` says where that
pointer is in the object. In a stripped binary the same class shows only
what RTTI knows: its bases and vtables, without sizes or fields. Types of
the standard library and the compiler's run time (`std::`, `__gnu_cxx::`,
`_IO_FILE`, ...) are left out unless `--types-all` is given or a pattern
names them.

`--types-cpp` prints the same types as C++ declarations instead, with
namespaces, access specifiers and the layout in comments:

```
// zoo.cpp:71, 48 bytes, from DWARF and RTTI
namespace zoo {

class Dog : public Animal, public Named {
    // 0x0  Animal (base, 32 bytes)
    // 0x20  Named (base, 8 bytes)
public:
    int tricks;                             // 0x28, 4 bytes
    // 0x2c  4 bytes of padding

    Dog();
    virtual const char* sound() const;      // vtable slot 3
    virtual const char* name() const;       // vtable slot 4
};

// vtable at 0x3c50:
//   [0] 0x129a
...
}  // namespace zoo
```

In a project, `kire db app.db type BINARY NAME` (and a type's page in
the viewer, MCP's `type_info`) also says where the type is used: the
types with a member of it or pointing to it, the globals of it, the
functions taking or returning it (their prototypes from debug
information, the project and headers, and the structs recovered for
their pointers), and the fields read and written through its pointers
as the whole-program analysis saw them, an offset inside an embedded
struct named as in it (`base_ci +0x8`). A typedef and the struct it
names count as one.

```
$ kire db app.db type structs-O0g node
...
Used by:
  Members of:
    struct list: node* head
    struct node: node* next
  Functions:
    count_pos (0x11d3): parameter 1 (struct node* n)
    push (0x1212): result (struct node*)
  Fields read and written through its pointers:
    +0x4 pos: 1 function, 0 writes
      count_pos (0x11d3) reads, through parameter 1
    +0x10 next: 1 function, 0 writes
      count_pos (0x11d3) reads, through parameter 1
```
