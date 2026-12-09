//! C++ class recovery through the `zword` CLI on real compiler output:
//! `tests/fixtures/classes/hier.cpp` built by GCC (ELF), clang with the
//! MSVC ABI (PE), clang for arm64 macOS (Mach-O) and MinGW GCC (PE with
//! Itanium RTTI); see `build.sh` there.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/classes")
        .join(name)
}

fn zword(store: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{args:?} failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("{args:?} printed invalid JSON ({error}): {stdout}"))
}

const CLASSES: [&str; 14] = [
    "Animal",
    "Base",
    "Box<double>",
    "Box<int>",
    "Circle",
    "Diamond",
    "Dog",
    "Left",
    "Named",
    "Printable",
    "Right",
    "Shape",
    "Square",
    "Widget",
];

fn names(answer: &Value) -> Vec<String> {
    answer["classes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap().to_owned())
        .collect()
}

fn bases(answer: &Value) -> Vec<(String, i64, bool)> {
    answer["class"]["bases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|base| base["direct"] == true)
        .map(|base| {
            (
                base["name"].as_str().unwrap().to_owned(),
                base["offset"].as_i64().unwrap(),
                base["virtual"].as_bool().unwrap(),
            )
        })
        .collect()
}

/// A PE from the fuzzer (minimised from `hier-msvc-O0.exe`) whose image
/// base plus a pseudo-relocation RVA does not fit in 64 bits: reading the
/// MinGW pseudo-relocations overflowed. The answer may be anything but a
/// panic.
#[test]
fn classes_of_a_pe_whose_base_plus_rva_overflows() {
    let scratch = fixtures::Scratch::new("classes-fuzz");
    let store = scratch.0.join("store");
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fuzz/mingw-pseudo-reloc-base-overflow.bin");
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("classes")
        .arg(&path)
        .arg("--store")
        .arg(&store)
        .output()
        .expect("running zword");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_ne!(output.status.code(), Some(101), "{stderr}");
}

#[test]
fn classes_bases_and_vtables_are_recovered_for_every_abi() {
    let scratch = fixtures::Scratch::new("classes-cli");
    let store = scratch.0.join("store");
    for (file, abi) in [
        ("hier-gcc-O2", "itanium"),
        ("hier-macho-O2.dylib", "itanium"),
        ("hier-mingw-O2.exe", "itanium"),
        ("hier-msvc-O0.exe", "msvc"),
    ] {
        let path = fixture(file);
        let path = path.to_str().unwrap();
        let list = zword(&store, &["classes", path, "--limit", "100"]);
        assert_eq!(list["abi"], abi, "{file}: {list}");
        let found = names(&list);
        for class in CLASSES {
            assert!(
                found.iter().any(|name| name == class),
                "{file}: {class} in {found:?}"
            );
        }
        let dog = zword(&store, &["class", path, "Dog"]);
        assert_eq!(
            bases(&dog),
            vec![("Animal".to_owned(), 0, false)],
            "{file}: {dog}"
        );
        assert!(
            !dog["class"]["vtables"][0]["slots"]
                .as_array()
                .unwrap()
                .is_empty(),
            "{file}: {dog}"
        );
        let widget = zword(&store, &["class", path, "Widget"]);
        let widget_bases = bases(&widget);
        assert_eq!(widget_bases.len(), 2, "{file}: {widget}");
        assert_eq!(widget_bases[0], ("Named".to_owned(), 0, false), "{file}");
        assert_eq!(widget_bases[1].0, "Printable", "{file}");
        assert_eq!(widget_bases[1].1, 16, "{file}");
        assert_eq!(
            widget["class"]["vtables"].as_array().unwrap().len(),
            2,
            "{file}: {widget}"
        );
        let left = zword(&store, &["class", path, "Left"]);
        let left_bases = bases(&left);
        assert_eq!(left_bases.len(), 1, "{file}: {left}");
        assert_eq!(left_bases[0].0, "Base");
        assert!(left_bases[0].2, "{file}: virtual base: {left}");
        let diamond = zword(&store, &["class", path, "Diamond"]);
        let diamond_bases: Vec<String> = bases(&diamond).into_iter().map(|b| b.0).collect();
        assert!(
            diamond_bases.contains(&"Left".to_owned()),
            "{file}: {diamond}"
        );
        assert!(
            diamond_bases.contains(&"Right".to_owned()),
            "{file}: {diamond}"
        );
        let missing = zword(&store, &["class", path, "NoSuchClass"]);
        assert_eq!(missing["status"], "not_found");
    }
}

#[test]
fn virtual_calls_are_named_in_decompile_callees_and_callers() {
    let scratch = fixtures::Scratch::new("classes-calls");
    let store = scratch.0.join("store");
    let path = fixture("hier-gcc-O2");
    let path = path.to_str().unwrap();
    let answer = zword(&store, &["decompile", path, "use_animal"]);
    assert_eq!(answer["address"], "0x3230", "{answer}");
    let text = answer["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("uint32_t use_animal(Animal const* rdi)"),
        "{text}"
    );
    assert_eq!(answer["analysis_status"], "partial", "{answer}");
    // The source is `int use_animal(const Animal *a)`: the parameter type is
    // the symbol's, its register is inferred, and the returns (`add eax, ebp`)
    // show a 32-bit result whose signedness nothing here proves.
    assert_eq!(
        answer["classes"]["signature"],
        serde_json::json!({
            "basis": "mangled_symbol",
            "symbol": "use_animal(Animal const*)",
            "parameters": [{"parameter": 1, "location": "rdi", "type": "Animal const*"}],
            "inferred_placement": true,
            "return_type": {
                "type": "uint32_t",
                "basis": "every_return_zero_extends_32_bits",
                "signedness": "unresolved",
            },
        }),
        "{answer}"
    );
    assert!(text.contains("Animal::describe("), "{text}");
    assert!(text.contains("Animal::speak("), "{text}");
    let calls = answer["classes"]["virtual_calls"].as_array().unwrap();
    assert_eq!(calls.len(), 2, "{answer}");
    assert!(calls.iter().all(|call| call["inferred"] == true));
    assert!(calls.iter().all(|call| call["basis"] == "parameter_type"));
    let describe = calls.iter().find(|call| call["slot"] == 5).unwrap();
    assert_eq!(describe["class"], "Animal");
    assert_eq!(describe["overriders"][0]["class"], "Dog", "{describe}");
    let plain = zword(&store, &["decompile", path, "use_animal", "--no-classes"]);
    assert!(plain.get("classes").is_none());
    assert!(!plain["pseudocode"].as_str().unwrap().contains("Animal::"));
    assert!(
        plain["pseudocode"]
            .as_str()
            .unwrap()
            .contains("uint64_t use_animal(uint64_t *rdi)"),
        "{plain}"
    );
    let evidence = zword(&store, &["decompile", path, "use_animal", "--evidence"]);
    let header = evidence["lines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| {
            line["text"]
                .as_str()
                .is_some_and(|text| text.contains("use_animal("))
        })
        .unwrap();
    assert_eq!(header["text"], "uint64_t use_animal(uint64_t *rdi) {");
    assert_eq!(
        header["class_text"],
        "uint32_t use_animal(Animal const* rdi) {"
    );
    let callees = zword(&store, &["callees", path, "use_animal"]);
    assert_eq!(
        callees["virtual_callees"]["calls"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "{callees}"
    );
    let callers = zword(&store, &["callers", path, "_ZNK6Animal8describeEi"]);
    let rows = callers["virtual_callers"]["callers"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|row| row["function"]["name"] == "use_animal"),
        "{callers}"
    );

    let matches = zword(&store, &["find-function", path, "use_animal"]);
    assert_eq!(matches["total"], 2, "{matches}");
    for subject in ["_Z10use_animalPK6Animal@plt", "0x3140"] {
        let thunk = zword(&store, &["decompile", path, subject]);
        assert_eq!(thunk["address"], "0x3140", "{thunk}");
        // A tail jump hands on its argument registers, XMM0 among them, and
        // the stub's own code does not say whether the callee takes a
        // floating-point argument. The text says so: it shows the call's
        // arguments as unknown (`use_animal(?)`), claiming none of them, so
        // semantic row 83 does not report XMM0 as an argument left out
        // (`xmm_results::excuse`) and the answer is complete.
        assert_eq!(thunk["status"], "complete", "{thunk}");
        assert!(
            thunk["pseudocode"]
                .as_str()
                .is_some_and(|text| text.contains("_Z10use_animalPK6Animal(?)")),
            "{thunk}"
        );
    }
    let destructor = zword(&store, &["decompile", path, "Dog::~Dog"]);
    assert_eq!(destructor["status"], "ambiguous", "{destructor}");
}

/// The declaration `decompile` shows for `name`, and `classes.signature`.
fn declaration(store: &Path, path: &str, name: &str) -> (String, Value) {
    let answer = zword(store, &["decompile", path, name]);
    let text = answer["pseudocode"].as_str().unwrap();
    let header = text
        .lines()
        .find(|line| line.ends_with(") {") && !line.starts_with(' '))
        .unwrap_or_else(|| panic!("no declaration for {name}: {text}"));
    (header.to_owned(), answer["classes"]["signature"].clone())
}

/// Declarations against the authored source `tests/fixtures/classes/hier.cpp`.
/// The symbol gives parameter types; a result is narrowed only where every
/// return shows a zero-extended 32-bit value, and is never given a sign.
#[test]
fn declarations_take_parameter_types_from_the_own_symbol() {
    let scratch = fixtures::Scratch::new("classes-declarations");
    let store = scratch.0.join("store");
    // (symbol, System V x86-64 declaration, AArch64 Mach-O declaration)
    let typed = [
        // NOINLINE int use_animal(const Animal *a)
        (
            "_Z10use_animalPK6Animal",
            "uint32_t use_animal(Animal const* rdi) {",
            "uint32_t use_animal(Animal const* x0) {",
        ),
        // NOINLINE int make_and_use_dog(int k)
        (
            "_Z16make_and_use_dogi",
            "uint32_t make_and_use_dog(int rdi) {",
            "uint32_t make_and_use_dog(int x0) {",
        ),
        // NOINLINE void drop(Shape *s)
        (
            "_Z4dropP5Shape",
            "void drop(Shape* rdi) {",
            "void drop(Shape* x0) {",
        ),
        // NOINLINE int use_base(const Base *b): the result is a virtual
        // call's, whose width the returns do not show.
        (
            "_Z8use_basePK4Base",
            "uint64_t use_base(Base const* rdi) {",
            "uint64_t use_base(Base const* x0) {",
        ),
        // virtual int Animal::describe(int k) const
        (
            "_ZNK6Animal8describeEi",
            "uint32_t Animal::describe(Animal const* rdi, int rsi) {",
            "uint32_t Animal::describe(Animal const* x0, int x1) {",
        ),
        // void *operator new(zw_size n)
        (
            "_Znwm",
            "uint64_t _Znwm(unsigned long rdi) {",
            "uint64_t _Znwm(unsigned long x0) {",
        ),
    ];
    for (fixture_name, column) in [("hier-gcc-O2", 0), ("hier-macho-O2.dylib", 1)] {
        let path = fixture(fixture_name);
        let path = path.to_str().unwrap();
        for (symbol, sysv, aarch64) in typed {
            let name = if column == 0 {
                symbol.to_owned()
            } else {
                format!("_{symbol}")
            };
            let (header, signature) = declaration(&store, path, &name);
            assert_eq!(header, [sysv, aarch64][column], "{fixture_name} {symbol}");
            assert_eq!(signature["basis"], "mangled_symbol", "{signature}");
            assert_eq!(signature["inferred_placement"], true, "{signature}");
            let narrowed = header.starts_with("uint32_t ");
            let returned = &signature["return_type"];
            if narrowed {
                assert_eq!(returned["signedness"], "unresolved", "{signature}");
            } else if header.starts_with("uint64_t ") {
                assert_eq!(returned, "unresolved", "{signature}");
            } else {
                assert_eq!(returned, "not_typed_by_symbol", "{signature}");
            }
            // The stored text is what it was.
            let plain = zword(&store, &["decompile", path, &name, "--no-classes"]);
            assert!(plain.get("classes").is_none(), "{plain}");
            assert!(
                !plain["pseudocode"].as_str().unwrap().contains(&header),
                "{plain}"
            );
        }
        // A member function whose object the body never reads has fewer
        // locations than the symbol has parameters: left as it is.
        // virtual int Animal::speak() const { return 1; }
        let speak = if column == 0 {
            "_ZNK6Animal5speakEv"
        } else {
            "__ZNK6Animal5speakEv"
        };
        let (header, signature) = declaration(&store, path, speak);
        assert_eq!(header, "uint64_t Animal::speak() {", "{fixture_name}");
        assert!(signature.is_null(), "{signature}");
    }
    // A deleting destructor is a member function: its object comes first.
    let path = fixture("hier-gcc-O2");
    let (header, signature) = declaration(&store, path.to_str().unwrap(), "_ZN3DogD0Ev");
    assert_eq!(header, "uint64_t Dog::~Dog(Dog* rdi) {");
    assert_eq!(
        signature["parameters"],
        serde_json::json!([{
            "parameter": 1,
            "location": "rdi",
            "type": "Dog*",
            "implicit_object": true,
        }])
    );
}

fn write_msvc_driver(path: &Path, code: &[u8]) {
    let mut image = std::fs::read(fixture("hier-msvc-O0.exe")).unwrap();
    // Substitute the large driver function at 0x140001210. The checked
    // fixture's original RTTI, vtables and slot functions remain intact.
    image[0x610..0x610 + code.len()].copy_from_slice(code);
    std::fs::write(path, image).unwrap();
}

fn pe_u16(image: &mut [u8], at: usize, value: u16) {
    image[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn pe_u32(image: &mut [u8], at: usize, value: u32) {
    image[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn pe_u64(image: &mut [u8], at: usize, value: u64) {
    image[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn pe_words(image: &mut [u8], at: usize, words: &[u64]) {
    for (index, word) in words.iter().enumerate() {
        pe_u64(image, at + 8 * index, *word);
    }
}

/// A PE32+ image whose Itanium RTTI is stated by its data alone: there is
/// no import, base relocation or symbol table entry that names the typeinfo
/// classes, as in a MinGW link against a static libstdc++/libc++abi.
///
/// | RVA    | content                                              |
/// |--------|------------------------------------------------------|
/// | 0x1000 | `.text`: `ret` at 0x1000, 0x1008 and 0x1010           |
/// | 0x2000 | `__class_type_info` vtable (address point 0x2010)     |
/// | 0x2020 | `__si_class_type_info` vtable (0x2030)                |
/// | 0x2040 | `Shape` vtable (0x2050)                               |
/// | 0x2060 | `__class_type_info` typeinfo                          |
/// | 0x2080 | `__si_class_type_info` typeinfo                       |
/// | 0x20a0 | `Shape` typeinfo                                      |
/// | 0x20b0 | `Circle : Shape` typeinfo                             |
/// | 0x20c8 | `Circle` vtable (0x20d8)                              |
/// | 0x20e8 | `std::type_info` typeinfo                             |
/// | 0x2130 | `N10__cxxabiv117__class_type_infoE`                   |
/// | 0x2160 | `N10__cxxabiv120__si_class_type_infoE`                |
/// | 0x2190 | `5Shape`, 0x2198 `6Circle`, 0x21a8 `St9type_info`     |
/// | 0x2220 | `extra_name_pointers` words naming the si_class name  |
fn static_rtti_pe() -> Vec<u8> {
    static_rtti_pe_with_name_pointers(0)
}

/// As [`static_rtti_pe`], with `extra_name_pointers` words that name the
/// `__si_class_type_info` string: more than 64 make the name scan hit its
/// bound.
fn static_rtti_pe_with_name_pointers(extra_name_pointers: usize) -> Vec<u8> {
    let base = 0x1_4000_0000_u64;
    // The extra words need a larger .rdata (the section stays aligned to
    // the 0x1000 section alignment inside the same SizeOfImage).
    let rdata_size = if extra_name_pointers == 0 {
        0x200
    } else {
        0x600
    };
    let mut image = vec![0_u8; 0x400 + rdata_size];
    image[..2].copy_from_slice(b"MZ");
    pe_u32(&mut image, 0x3c, 0x40);
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe_u16(&mut image, 0x44, 0x8664); // AMD64
    pe_u16(&mut image, 0x46, 2); // sections
    pe_u16(&mut image, 0x54, 0xf0); // optional header size
    pe_u16(&mut image, 0x56, 0x22); // executable image, large address aware
    let optional = 0x58;
    pe_u16(&mut image, optional, 0x20b); // PE32+
    pe_u32(&mut image, optional + 4, 0x200); // SizeOfCode
    pe_u32(&mut image, optional + 8, rdata_size as u32); // SizeOfInitializedData
    pe_u32(&mut image, optional + 16, 0x1000); // AddressOfEntryPoint
    pe_u32(&mut image, optional + 20, 0x1000); // BaseOfCode
    pe_u64(&mut image, optional + 24, base);
    pe_u32(&mut image, optional + 32, 0x1000); // SectionAlignment
    pe_u32(&mut image, optional + 36, 0x200); // FileAlignment
    pe_u16(&mut image, optional + 40, 6);
    pe_u16(&mut image, optional + 48, 6);
    pe_u32(&mut image, optional + 56, 0x3000); // SizeOfImage
    pe_u32(&mut image, optional + 60, 0x200); // SizeOfHeaders
    pe_u16(&mut image, optional + 68, 3); // console subsystem
    pe_u64(&mut image, optional + 72, 0x100000);
    pe_u64(&mut image, optional + 80, 0x1000);
    pe_u64(&mut image, optional + 88, 0x100000);
    pe_u64(&mut image, optional + 96, 0x1000);
    pe_u32(&mut image, optional + 108, 16); // data directories
    for (index, (name, virtual_size, rva, raw, raw_offset, characteristics)) in [
        (
            &b".text\0\0\0"[..],
            0x100_u32,
            0x1000_u32,
            0x200_u32,
            0x200_u32,
            0x6000_0020_u32,
        ),
        (
            &b".rdata\0\0"[..],
            rdata_size as u32,
            0x2000_u32,
            rdata_size as u32,
            0x400_u32,
            0x4000_0040_u32,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x148 + index * 40;
        image[at..at + name.len()].copy_from_slice(name);
        pe_u32(&mut image, at + 8, virtual_size);
        pe_u32(&mut image, at + 12, rva);
        pe_u32(&mut image, at + 16, raw);
        pe_u32(&mut image, at + 20, raw_offset);
        pe_u32(&mut image, at + 36, characteristics);
    }
    for at in [0x200, 0x208, 0x210] {
        image[at] = 0xc3;
    }
    // The typeinfo classes' vtables: offset-to-top, typeinfo object, slots.
    pe_words(
        &mut image,
        0x400,
        &[0, base + 0x2060, base + 0x1000, base + 0x1008],
    );
    pe_words(
        &mut image,
        0x420,
        &[0, base + 0x2080, base + 0x1000, base + 0x1008],
    );
    // Shape's vtable, its typeinfo, and Circle's typeinfo and vtable.
    pe_words(
        &mut image,
        0x440,
        &[0, base + 0x20a0, base + 0x1000, base + 0x1008],
    );
    pe_words(&mut image, 0x4a0, &[base + 0x2010, base + 0x2190]);
    pe_words(
        &mut image,
        0x4b0,
        &[base + 0x2030, base + 0x2198, base + 0x20a0],
    );
    pe_words(
        &mut image,
        0x4c8,
        &[0, base + 0x20b0, base + 0x1000, base + 0x1008],
    );
    // The typeinfo classes' own typeinfo objects, named by their mangled
    // names. libstdc++ makes __class_type_info's object an si_class one
    // (it derives from std::type_info), so both use the si_class vtable.
    pe_words(
        &mut image,
        0x460,
        &[base + 0x2030, base + 0x2130, base + 0x20e8, 0],
    );
    pe_words(
        &mut image,
        0x480,
        &[base + 0x2030, base + 0x2160, base + 0x2060, 0],
    );
    // std::type_info's typeinfo, the base of __class_type_info.
    pe_words(&mut image, 0x4e8, &[base + 0x2010, base + 0x21a8]);
    image[0x530..0x530 + 34].copy_from_slice(b"N10__cxxabiv117__class_type_infoE\0");
    image[0x560..0x560 + 37].copy_from_slice(b"N10__cxxabiv120__si_class_type_infoE\0");
    image[0x590..0x597].copy_from_slice(b"5Shape\0");
    image[0x598..0x5a0].copy_from_slice(b"6Circle\0");
    image[0x5a8..0x5a8 + 13].copy_from_slice(b"St9type_info\0");
    // Words whose value is the si_class name string: each is read as the
    // name field of a typeinfo object eight bytes before it.
    for index in 0..extra_name_pointers {
        pe_u64(&mut image, 0x620 + 8 * index, base + 0x2160);
    }
    image
}

/// H4: a MinGW PE that links the C++ runtime statically carries Itanium
/// typeinfo objects and vtable headers but no relocation, import or symbol
/// that names them. `zword classes` reported `abi: none` and no classes.
#[test]
fn mingw_static_rtti_classes_are_recovered() {
    let scratch = fixtures::Scratch::new("classes-mingw-static");
    let store = scratch.0.join("store");
    let path = fixtures::write(&scratch.0, &static_rtti_pe());
    let path = path.to_str().unwrap();
    let list = zword(&store, &["classes", path, "--limit", "100"]);
    assert_eq!(list["abi"], "itanium", "{list}");
    let found = names(&list);
    for class in ["Shape", "Circle"] {
        assert!(
            found.iter().any(|name| name == class),
            "{class} in {found:?}"
        );
    }
    let circle = zword(&store, &["class", path, "Circle"]);
    assert_eq!(
        bases(&circle),
        vec![("Shape".to_owned(), 0, false)],
        "{circle}"
    );
    let tables = circle["class"]["vtables"].as_array().unwrap();
    assert_eq!(tables.len(), 1, "{circle}");
    assert_eq!(tables[0]["source"], "itanium_rtti", "{circle}");
    let slots = tables[0]["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 2, "{circle}");
    assert_eq!(slots[0]["target"], "0x140001000", "{circle}");
    let shape = zword(&store, &["class", path, "Shape"]);
    assert_eq!(shape["class"]["kind"], "class", "{shape}");
    assert!(
        !shape["class"]["vtables"].as_array().unwrap().is_empty(),
        "{shape}"
    );
    // A null or unreadable base word is not a class named after address
    // zero: the typeinfo classes state std::type_info, and it resolves.
    let info = zword(&store, &["class", path, "__cxxabiv1::__class_type_info"]);
    assert_eq!(
        bases(&info),
        vec![("std::type_info".to_owned(), 0, false)],
        "{info}"
    );
    assert!(
        bases(&info)
            .iter()
            .all(|(name, _, _)| !name.starts_with("typeinfo_")),
        "{info}"
    );
}

/// H4 honesty: more typeinfo-class name references than the name scan reads
/// are reported as a partial model, not dropped silently; the classes the
/// image states are still recovered.
#[test]
fn mingw_static_rtti_reports_a_name_scan_bound() {
    let scratch = fixtures::Scratch::new("classes-mingw-static-bound");
    let store = scratch.0.join("store");
    let path = fixtures::write(&scratch.0, &static_rtti_pe_with_name_pointers(65));
    let path = path.to_str().unwrap();
    let list = zword(&store, &["classes", path, "--limit", "100"]);
    assert_eq!(list["abi"], "itanium", "{list}");
    assert_eq!(list["status"], "partial", "{list}");
    let reasons = list["partial_reasons"].as_array().unwrap();
    assert!(
        reasons.iter().any(|reason| reason
            .as_str()
            .is_some_and(|text| text.contains("more typeinfo objects"))),
        "{list}"
    );
    let found = names(&list);
    for class in ["Shape", "Circle"] {
        assert!(
            found.iter().any(|name| name == class),
            "{class} in {found:?}"
        );
    }
}

#[test]
fn msvc_virtual_calls_require_the_reaching_vptr_store() {
    let scratch = fixtures::Scratch::new("classes-msvc-reaching-vptr");
    let store = scratch.0.join("store");
    let path = scratch.0.join("reaching-vptr.exe");
    let code = [
        0x48, 0x81, 0xec, 0x08, 0x01, 0x00, 0x00, // sub rsp, 0x108
        0x45, 0x85, 0xc0, 0x75, 0x22, // if r8d != 0, take the second case
        0x48, 0x8d, 0x05, 0x15, 0x14, 0x00, 0x00, // lea rax, [Animal vtable]
        0x48, 0x89, 0x01, // mov [rcx], rax
        0x48, 0x8d, 0x15, 0xeb, 0x0d, 0x00, 0x00, // lea rdx, [Dog vtable]
        0x48, 0x89, 0x51, 0x08, // mov [rcx + 8], rdx (disjoint)
        0x48, 0x8b, 0x01, 0xff, 0x10, // call slot 0 of [rcx]
        0x48, 0x81, 0xc4, 0x08, 0x01, 0x00, 0x00, 0xc3, // return
        0x85, 0xd2, 0x74, 0x0c, // if edx == 0, take the Dog branch
        0x48, 0x8d, 0x05, 0xef, 0x13, 0x00, 0x00, // lea rax, [Animal vtable]
        0x48, 0x89, 0x01, 0xeb, 0x0a, // mov [rcx], rax; jump to join
        0x48, 0x8d, 0x05, 0xc3, 0x0d, 0x00, 0x00, // lea rax, [Dog vtable]
        0x48, 0x89, 0x01, // mov [rcx], rax
        0x48, 0x8b, 0x01, 0xff, 0x10, // call slot 0 of [rcx] at the join
        0x48, 0x81, 0xc4, 0x08, 0x01, 0x00, 0x00, 0xc3, // return
    ];
    write_msvc_driver(&path, &code);

    let answer = zword(
        &store,
        &["decompile", path.to_str().unwrap(), "0x140001210"],
    );
    let classes = &answer["classes"];
    let calls = classes["virtual_calls"].as_array().unwrap();
    assert_eq!(calls.len(), 1, "{classes}");
    assert_eq!(calls[0]["site"], "0x140001234", "{classes}");
    assert_eq!(calls[0]["class"], "Animal", "{classes}");
    assert_eq!(calls[0]["basis"], "vtable_store", "{classes}");
    assert_eq!(calls[0]["evidence"], "0x140001223", "{classes}");
    assert_eq!(calls[0]["target"], "0x140001c10", "{classes}");
    assert_eq!(calls[0]["inferred"], true, "{classes}");
    assert_eq!(
        classes["unresolved"],
        serde_json::json!([{"site": "0x14000125b", "slot": 0}]),
        "{classes}"
    );
}

#[test]
fn msvc_checked_direct_call_does_not_count_as_virtual_dispatch() {
    let scratch = fixtures::Scratch::new("classes-msvc-checked-call");
    let store = scratch.0.join("store");
    let path = scratch.0.join("checked-direct.exe");
    // A checked direct call like those in Shell32's DllGetClassObject. RAX
    // carries a vtable-derived address in both paths, while only the
    // indirect branch uses the register value as the call target.
    let code = [
        0x48, 0x81, 0xec, 0x08, 0x01, 0x00, 0x00, // sub rsp, 0x108
        0x48, 0x8b, 0x01, 0x48, 0x8b, 0x00, // mov rax, [[rcx]]
        0x48, 0x8d, 0x15, 0xec, 0x09, 0x00, 0x00, // lea rdx, [Animal::slot_0]
        0x48, 0x39, 0xd0, 0x75, 0x07, // cmp rax, rdx; jne indirect
        0xe8, 0xe2, 0x09, 0x00, 0x00, 0xeb, 0x02, // call Animal::slot_0; jmp done
        0xff, 0xd0, // call rax
        0x48, 0x81, 0xc4, 0x08, 0x01, 0x00, 0x00, 0xc3, // return
    ];
    write_msvc_driver(&path, &code);

    let answer = zword(
        &store,
        &["decompile", path.to_str().unwrap(), "0x140001210"],
    );
    assert_eq!(answer["classes"]["virtual_calls"], serde_json::json!([]));
    assert_eq!(
        answer["classes"]["unresolved"],
        serde_json::json!([{"site": "0x140001230", "slot": 0}]),
        "{answer}"
    );
}

#[test]
fn msvc_constructor_receiver_survives_a_private_stack_spill() {
    let scratch = fixtures::Scratch::new("classes-msvc-constructor");
    let store = scratch.0.join("store");
    let path = fixture("hier-msvc-O0.exe");
    let path = path.to_str().unwrap();
    // Class inspection indexes references and discovers constructor stores
    // on this stripped PE. A cold decompile need not build that index.
    let dog = zword(&store, &["class", path, "Dog"]);
    assert!(
        dog["class"]["constructors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|constructor| {
                constructor["address"] == "0x140001690" && constructor["source"] == "vtable_store"
            }),
        "{dog}"
    );
    // make_and_use_dog in the original compiler output. The constructor
    // takes RCX at 0x1400011cc. The function saves and reloads that pointer
    // from its own frame before calling slot 5, and then loads it again
    // after the indirect call, which may have changed object memory.
    let answer = zword(&store, &["decompile", path, "0x1400011a0"]);
    let classes = &answer["classes"];
    let calls = classes["virtual_calls"].as_array().unwrap();
    assert_eq!(calls.len(), 1, "{classes}");
    assert_eq!(calls[0]["site"], "0x1400011e7", "{classes}");
    assert_eq!(calls[0]["slot"], 5, "{classes}");
    assert_eq!(calls[0]["class"], "Dog", "{classes}");
    assert_eq!(calls[0]["basis"], "constructor", "{classes}");
    assert_eq!(calls[0]["constructor"], "0x140001690", "{classes}");
    assert_eq!(calls[0]["evidence"], "0x1400011cc", "{classes}");
    assert_eq!(calls[0]["target"], "0x140001a20", "{classes}");
    assert_eq!(
        classes["unresolved"],
        serde_json::json!([{"site": "0x1400011fe", "slot": 4}]),
        "{classes}"
    );
}

#[test]
fn msvc_virtual_calls_use_a_qualified_receiver_parameter_type() {
    let scratch = fixtures::Scratch::new("classes-msvc-typed-receiver");
    let store = scratch.0.join("store");
    let path = fixture("hier-msvc-O0.exe");
    let path = path.to_str().unwrap();
    let entry = "0x140001120";
    let apply = |signature| {
        let answer = zword(
            &store,
            &[
                "types-apply",
                path,
                "--address",
                entry,
                "--signature",
                signature,
            ],
        );
        assert_eq!(answer["status"], "applied", "{answer}");
        zword(&store, &["decompile", path, entry])
    };
    let typed = apply("int use_animal(struct Animal const * const a)");
    let calls = typed["classes"]["virtual_calls"].as_array().unwrap();
    assert_eq!(calls.len(), 2, "{typed}");
    for (call, (site, target)) in calls.iter().zip([
        ("0x140001136", "0x140001c30"),
        ("0x140001145", "0x140001c10"),
    ]) {
        assert_eq!(call["site"], site, "{call}");
        assert_eq!(call["target"], target, "{call}");
        assert_eq!(call["class"], "Animal", "{call}");
        assert_eq!(call["type"], "const struct Animal *const", "{call}");
        assert_eq!(call["parameter"], 1, "{call}");
        assert_eq!(call["basis"], "applied_type", "{call}");
        assert_eq!(call["dynamic"], false, "{call}");
        assert_eq!(call["overriders"][0]["class"], "Dog", "{call}");
    }

    let ambiguous = apply("int use_animal(struct Animal **a)");
    assert_eq!(ambiguous["classes"]["virtual_calls"], serde_json::json!([]));
    assert_eq!(
        ambiguous["classes"]["unresolved"],
        serde_json::json!([
            {"site": "0x140001136", "slot": 5},
            {"site": "0x140001145", "slot": 0},
        ])
    );
}

/// The class model and the virtual-call records a process stores give a
/// later process the same answers, and a damaged or deleted store copy is
/// rebuilt with the same answers.
#[test]
fn stored_class_models_answer_as_built_ones() {
    let scratch = fixtures::Scratch::new("classes-persist");
    let store = scratch.0.join("store");
    let path = fixture("hier-gcc-O2");
    let path = path.to_str().unwrap();
    let calls: [&[&str]; 5] = [
        &["decompile", path, "use_animal"],
        &["decompile", path, "use_animal", "--detail", "full"],
        &["callees", path, "use_animal"],
        &["callers", path, "_ZNK6Animal8describeEi"],
        &["classes", path, "--detail", "full", "--limit", "100"],
    ];
    let run = || -> Vec<Value> {
        calls
            .iter()
            .map(|args| {
                let mut answer = zword(&store, args);
                // Reports how this call prepared, not what it found.
                if let Some(object) = answer.as_object_mut() {
                    object.remove("input");
                }
                answer
            })
            .collect()
    };
    let built = run();
    let directory = std::fs::read_dir(store.join("objects"))
        .unwrap()
        .flatten()
        .flat_map(|prefix| std::fs::read_dir(prefix.path()).unwrap().flatten())
        .map(|object| object.path().join("classes").join("v1"))
        .find(|path| path.is_dir())
        .expect("the class model is stored");
    let models: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("model-"))
        .map(|entry| entry.path())
        .collect();
    assert!(!models.is_empty());
    assert!(
        std::fs::read_dir(directory.join("calls"))
            .unwrap()
            .next()
            .is_some()
    );
    assert_eq!(run(), built, "answers from the stored model");
    for model in &models {
        let mut bytes = std::fs::read(model).unwrap();
        bytes[20] ^= 0x20;
        std::fs::write(model, bytes).unwrap();
    }
    assert_eq!(run(), built, "answers after a damaged model");
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(run(), built, "answers after the stored copies were deleted");
}

/// Corrupted copies of every fixture: the class tools and a decompile
/// answer or fail cleanly, never panic.
#[test]
fn corrupted_rtti_never_panics() {
    let scratch = fixtures::Scratch::new("classes-hostile");
    let store = scratch.0.join("store");
    let inputs = scratch.0.join("inputs");
    std::fs::create_dir_all(&inputs).unwrap();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for file in [
        "hier-gcc-O2",
        "hier-macho-O2.dylib",
        "hier-mingw-O2.exe",
        "hier-msvc-O0.exe",
    ] {
        let original = std::fs::read(fixture(file)).unwrap();
        for round in 0..6 {
            let mut bytes = original.clone();
            // Damage the RTTI data (within 4 KiB of the type names): random
            // words, some all-ones. Code and headers are left alone: a
            // damaged code section can stall the reference scan, which is
            // not what this test is about.
            let anchor = [&b"6Animal"[..], b"AUAnimal"]
                .iter()
                .find_map(|name| bytes.windows(name.len()).position(|w| w == *name))
                .expect("type name in fixture");
            let low = anchor.saturating_sub(2048).max(512);
            let high = (anchor + 2048).min(bytes.len() - 8);
            for _ in 0..64 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let at = low + (seed as usize) % (high - low);
                let value = if round % 2 == 0 { seed } else { u64::MAX };
                bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            let path = inputs.join(format!("{round}-{file}"));
            std::fs::write(&path, &bytes).unwrap();
            for args in [
                vec!["classes", path.to_str().unwrap()],
                vec!["class", path.to_str().unwrap(), "Dog"],
                vec!["class", path.to_str().unwrap(), "0x10"],
            ] {
                let output = Command::new(env!("CARGO_BIN_EXE_zword"))
                    .args(&args)
                    .arg("--store")
                    .arg(&store)
                    .output()
                    .expect("running zword");
                assert_ne!(
                    output.status.code(),
                    Some(101),
                    "{args:?} panicked: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}
