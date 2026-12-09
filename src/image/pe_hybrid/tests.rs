use super::*;

const BASE: u64 = 0x1_8000_0000;
const TEXT: u32 = 0x1000;
const TEXT_RAW: u32 = 0x400;
const RDATA: u32 = 0x3000;
const RDATA_RAW: u32 = 0x2400;
const NT: u32 = 0x80;

struct Fixture {
    layout: PeLayout,
    file: Vec<u8>,
}

impl Fixture {
    /// A PE32+ ARM64 layout: `.text` [0x1000, 0x3000) executable, `.rdata`
    /// [0x3000, 0x4000) with the load configuration at its start.
    fn new(machine: u16) -> Self {
        let mut file = vec![0; 0x4000];
        // Load configuration: Size = 0x140.
        file[RDATA_RAW as usize..RDATA_RAW as usize + 4].copy_from_slice(&0x140u32.to_le_bytes());
        Self {
            layout: PeLayout {
                machine,
                pe64: true,
                image_base: BASE,
                size_of_image: 0x5000,
                size_of_headers: 0x400,
                nt_offset: NT,
                load_config: (RDATA, 0x140),
                sections: vec![
                    SectionLayout {
                        virtual_address: TEXT,
                        virtual_size: 0x2000,
                        raw_offset: TEXT_RAW,
                        raw_size: 0x2000,
                        characteristics: SECTION_CODE | SECTION_EXECUTE,
                    },
                    SectionLayout {
                        virtual_address: RDATA,
                        virtual_size: 0x1000,
                        raw_offset: RDATA_RAW,
                        raw_size: 0x1000,
                        characteristics: 0x4000_0040,
                    },
                ],
            },
            file,
        }
    }

    fn put(&mut self, rva: u32, bytes: &[u8]) {
        let offset = self.layout.file_offset(rva, bytes.len() as u32).unwrap() as usize;
        self.file[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn put32(&mut self, rva: u32, value: u32) {
        self.put(rva, &value.to_le_bytes());
    }

    fn load_config_field(&mut self, offset: u32, value: u64, width: usize) {
        self.put(RDATA + offset, &value.to_le_bytes()[..width]);
    }

    /// An ARM64EC metadata record at RDATA + 0x200 with these words.
    fn metadata(&mut self, words: &[(usize, u32)]) {
        self.load_config_field(0xc8, BASE + u64::from(RDATA) + 0x200, 8);
        self.put32(RDATA + 0x200, 2);
        for &(index, value) in words {
            self.put32(RDATA + 0x200 + 4 * index as u32, value);
        }
    }

    fn code_map(&mut self, rows: &[(u32, u32)]) -> u32 {
        let rva = RDATA + 0x300;
        for (index, &(start, length)) in rows.iter().enumerate() {
            self.put32(rva + 8 * index as u32, start);
            self.put32(rva + 8 * index as u32 + 4, length);
        }
        rva
    }

    fn parse(&self) -> PeHybrid {
        parse(&self.layout, self.file.as_slice())
            .expect("readable metadata")
            .expect("hybrid metadata")
    }
}

/// The DVRT of an ARM64X image: a version 1 table at `.rdata` + 0x800,
/// found through the load configuration's section and offset fields.
fn dvrt(fixture: &mut Fixture, blocks: &[u8]) {
    let rva = RDATA + 0x800;
    fixture.load_config_field(0xe0, 0x800, 4);
    fixture.load_config_field(0xe4, 2, 2);
    let mut table = Vec::new();
    table.extend_from_slice(&1u32.to_le_bytes());
    table.extend_from_slice(&((12 + blocks.len()) as u32).to_le_bytes());
    table.extend_from_slice(&DVRT_SYMBOL_ARM64X.to_le_bytes());
    table.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
    table.extend_from_slice(blocks);
    fixture.put(rva, &table);
}

fn block(page: u32, entries: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&page.to_le_bytes());
    out.extend_from_slice(&((8 + entries.len()) as u32).to_le_bytes());
    out.extend_from_slice(entries);
    out
}

fn value_fixup(offset: u16, meta: u16, value: &[u8]) -> Vec<u8> {
    let mut out = (offset | (1 << 12) | (meta << 14)).to_le_bytes().to_vec();
    out.extend_from_slice(value);
    out
}

fn arm64x() -> Fixture {
    let mut fixture = Fixture::new(MACHINE_ARM64);
    let map = fixture.code_map(&[(0x1000, 0x800), (0x1800 | 1, 0x700), (0x2000 | 2, 0x100)]);
    // Entry-point ranges and redirections at RDATA + 0x400 and + 0x480,
    // extra runtime functions at + 0x500.
    let entry_points = RDATA + 0x400;
    fixture.put32(entry_points, 0x2000);
    fixture.put32(entry_points + 4, 0x2010);
    fixture.put32(entry_points + 8, 0x2000);
    let redirections = RDATA + 0x480;
    fixture.put32(redirections, 0x2000);
    fixture.put32(redirections + 4, 0x1900);
    let extra = RDATA + 0x500;
    fixture.put32(extra, 0x2020);
    fixture.put32(extra + 4, 0x2030);
    fixture.put32(extra + 8, 0x3600);
    fixture.metadata(&[
        (1, map),
        (2, 3),
        (3, entry_points),
        (4, redirections),
        (7, 0x3a00),
        (10, 0x1900),
        (11, 0x3b00),
        (12, 1),
        (13, 1),
        (16, extra),
        (17, 12),
        (19, 0x3c00),
    ]);
    // The x64 view: machine AMD64 and entry point 0x2000.
    let mut entries = value_fixup((NT + 4) as u16, 1, &MACHINE_AMD64.to_le_bytes());
    entries.extend(value_fixup(
        (NT + 24 + 16) as u16,
        2,
        &0x2000u32.to_le_bytes(),
    ));
    // A delta of -5 * 8 at a code word, and a zero fill.
    entries.extend_from_slice(&(0x10u16 | (2 << 12) | (3 << 14)).to_le_bytes());
    entries.extend_from_slice(&5u16.to_le_bytes());
    entries.extend_from_slice(&(0x20u16 | (3 << 14)).to_le_bytes());
    let mut blocks = block(0, &entries[..entries.len() - 2]);
    blocks.extend(block(0x1000, &entries[entries.len() - 2..]));
    dvrt(&mut fixture, &blocks);
    fixture
}

#[test]
fn arm64x_metadata_reads_the_code_map_tables_and_the_x64_view() {
    let hybrid = arm64x().parse();
    assert_eq!(hybrid.kind, HybridKind::Arm64x);
    assert_eq!(hybrid.version, 2);
    assert!(
        hybrid.partial_reasons.is_empty(),
        "{:?}",
        hybrid.partial_reasons
    );
    assert!(hybrid.code_map_is_complete());
    let architectures: Vec<_> = hybrid
        .code_ranges
        .iter()
        .map(|range| (range.start - BASE, range.end - BASE, range.architecture))
        .collect();
    assert_eq!(
        architectures,
        [
            (0x1000, 0x1800, CodeArchitecture::Arm64),
            (0x1800, 0x1f00, CodeArchitecture::Arm64ec),
            (0x2000, 0x2100, CodeArchitecture::X64),
        ]
    );
    assert_eq!(
        hybrid.code_ranges[1].row_file_offset,
        u64::from(RDATA_RAW + 0x308)
    );
    assert_eq!(
        hybrid.range_at(BASE + 0x2050).unwrap().architecture,
        CodeArchitecture::X64
    );
    assert!(hybrid.range_at(BASE + 0x1f80).is_none());
    assert!(hybrid.range_at(BASE + 0x2100).is_none());
    assert_eq!(
        hybrid.ranges_of(true),
        [(BASE + 0x1000, BASE + 0x1f00)],
        "ARM64 and ARM64EC rows that touch merge"
    );
    assert_eq!(hybrid.ranges_of(false), [(BASE + 0x2000, BASE + 0x2100)]);
    assert_eq!(
        hybrid.entry_point_ranges,
        [HybridEntryPointRange {
            start: BASE + 0x2000,
            end: BASE + 0x2010,
            entry_point: BASE + 0x2000
        }]
    );
    assert_eq!(
        hybrid.redirections,
        [HybridRedirection {
            source: BASE + 0x2000,
            destination: BASE + 0x1900
        }]
    );
    assert_eq!(hybrid.extra_runtime_functions.len(), 1);
    assert_eq!(hybrid.extra_runtime_functions[0].start, BASE + 0x2020);
    assert_eq!(hybrid.alternate_entry_point, Some(BASE + 0x1900));
    assert_eq!(hybrid.auxiliary_iat, Some(BASE + 0x3b00));
    assert_eq!(hybrid.auxiliary_iat_copy, Some(BASE + 0x3c00));
    assert_eq!(
        hybrid.pointers,
        [HybridPointer {
            field: "__os_arm64x_dispatch_call",
            address: BASE + 0x3a00
        }]
    );
    let view = hybrid.x64_view.expect("x64 view");
    assert_eq!(view.machine, Some(MACHINE_AMD64));
    assert_eq!(view.entry_point, Some(BASE + 0x2000));
    assert_eq!((view.values, view.deltas, view.zero_fills), (2, 1, 1));
    assert_eq!(view.fixups, 4);
    let fields: Vec<_> = view
        .header_fixups
        .iter()
        .map(|f| f.field.as_str())
        .collect();
    assert_eq!(
        fields,
        ["machine", "address_of_entry_point", "headers+0x10 (delta)"]
    );
    assert_eq!(view.header_fixups[2].value as i64, -40);
    assert!(!view.truncated);
}

#[test]
fn ordinary_images_have_no_hybrid_metadata() {
    let fixture = Fixture::new(MACHINE_ARM64);
    assert_eq!(parse(&fixture.layout, fixture.file.as_slice()), Ok(None));
    let mut no_config = Fixture::new(MACHINE_ARM64);
    no_config.layout.load_config = (0, 0);
    assert_eq!(
        parse(&no_config.layout, no_config.file.as_slice()),
        Ok(None)
    );
}

#[test]
fn a_metadata_pointer_outside_the_file_is_an_error() {
    let mut fixture = Fixture::new(MACHINE_ARM64);
    fixture.load_config_field(0xc8, BASE + 0x10_0000, 8);
    assert!(parse(&fixture.layout, fixture.file.as_slice()).is_err());
    fixture.load_config_field(0xc8, 0x1000, 8);
    assert!(parse(&fixture.layout, fixture.file.as_slice()).is_err());
    let mut other = Fixture::new(0x01c4);
    other.metadata(&[]);
    assert!(parse(&other.layout, other.file.as_slice()).is_err());
}

#[test]
fn hostile_code_maps_are_capped_and_bad_rows_dropped_with_reasons() {
    let mut fixture = Fixture::new(MACHINE_ARM64);
    let map = fixture.code_map(&[
        (0x1000, 0x100),           // ARM64, kept
        (0x1080 | 2, 0x100),       // overlaps the first: both dropped
        (0x1400 | 3, 0x10),        // reserved type
        (0x1500 | 1, 0),           // empty
        (0x4000, 0x10),            // not executable section data
        (0x2f00 | 2, 0x00ff_ffff), // past the image
        (0x1800 | 1, 0x100),       // ARM64EC, kept
    ]);
    fixture.metadata(&[(1, map), (2, 7)]);
    let hybrid = fixture.parse();
    assert_eq!(
        hybrid
            .code_ranges
            .iter()
            .map(|range| range.start - BASE)
            .collect::<Vec<_>>(),
        [0x1800]
    );
    assert!(!hybrid.code_map_is_complete());
    assert_eq!(
        hybrid
            .partial_reasons
            .iter()
            .filter(|reason| reason.starts_with(CODE_MAP_REASON))
            .count(),
        5,
        "{:?}",
        hybrid.partial_reasons
    );
    // A count past the cap reads only the cap's rows, which here are not
    // file data: the map is empty and says so.
    let mut huge = Fixture::new(MACHINE_ARM64);
    let map = huge.code_map(&[(0x1000, 0x10)]);
    huge.metadata(&[
        (1, map),
        (2, u32::MAX),
        (3, RDATA),
        (12, u32::MAX),
        (13, u32::MAX),
    ]);
    let hybrid = huge.parse();
    assert!(hybrid.code_ranges.is_empty());
    assert_eq!(hybrid.declared_code_ranges, u64::from(u32::MAX));
    assert!(!hybrid.code_map_is_complete());
    assert!(
        hybrid
            .partial_reasons
            .iter()
            .any(|reason| reason.contains("only the first 4096"))
    );
    assert!(hybrid.entry_point_ranges.len() <= MAX_TABLE_ROWS);
    // An unknown version is read, and said to be unknown.
    let mut version = Fixture::new(MACHINE_ARM64);
    let map = version.code_map(&[(0x1000, 0x10)]);
    version.metadata(&[(0, 9), (1, map), (2, 1)]);
    let hybrid = version.parse();
    assert_eq!(hybrid.code_ranges.len(), 1);
    assert!(
        hybrid
            .partial_reasons
            .iter()
            .any(|r| r.contains("version 9"))
    );
}

#[test]
fn malformed_dynamic_relocations_are_reasons_not_views() {
    for blocks in [
        // A block shorter than its header.
        vec![0, 0, 0, 0, 4, 0, 0, 0],
        // A block that runs past the table.
        vec![0, 0, 0, 0, 0x40, 0, 0, 0],
        // A value fixup whose value runs past its block.
        block(0, &(0x84u16 | (1 << 12) | (3 << 14)).to_le_bytes()),
        // The reserved fixup type.
        block(0, &(0x84u16 | (3 << 12)).to_le_bytes()),
    ] {
        let mut fixture = arm64x();
        dvrt(&mut fixture, &blocks);
        let hybrid = fixture.parse();
        assert!(hybrid.x64_view.is_none(), "{blocks:x?}");
        assert!(
            hybrid
                .partial_reasons
                .iter()
                .any(|reason| reason.starts_with("ARM64X dynamic relocations: ")),
            "{:?}",
            hybrid.partial_reasons
        );
        assert!(hybrid.code_map_is_complete(), "the code map stays usable");
    }
    // A table that declares more bytes than the cap.
    let mut fixture = arm64x();
    fixture.put32(RDATA + 0x804, u32::MAX);
    assert!(fixture.parse().x64_view.is_none());
    // Version 2 tables are not read.
    let mut fixture = arm64x();
    fixture.put32(RDATA + 0x800, 2);
    let hybrid = fixture.parse();
    assert!(
        hybrid
            .partial_reasons
            .iter()
            .any(|r| r.contains("version 2"))
    );
    // An ARM64X image without dynamic relocations has no described view.
    let mut fixture = arm64x();
    fixture.load_config_field(0xe0, 0, 4);
    fixture.load_config_field(0xe4, 0, 2);
    let hybrid = fixture.parse();
    assert!(hybrid.x64_view.is_none());
    assert!(
        hybrid
            .partial_reasons
            .iter()
            .any(|r| r.contains("not described"))
    );
}

#[test]
fn extra_runtime_functions_must_lie_in_x64_ranges() {
    let mut fixture = arm64x();
    let extra = RDATA + 0x500;
    // Row 1 starts in ARM64 code, row 2 runs past its x64 range.
    fixture.put32(extra + 12, 0x1010);
    fixture.put32(extra + 16, 0x1020);
    fixture.put32(extra + 24, 0x20f0);
    fixture.put32(extra + 28, 0x2200);
    fixture.put32(RDATA + 0x200 + 17 * 4, 36 + 5);
    let hybrid = fixture.parse();
    assert_eq!(hybrid.extra_runtime_functions.len(), 1);
    assert_eq!(
        hybrid
            .partial_reasons
            .iter()
            .filter(|reason| reason.starts_with("extra x64 runtime functions"))
            .count(),
        3,
        "{:?}",
        hybrid.partial_reasons
    );
}

#[test]
fn x86_chpe_metadata_marks_arm64_ranges() {
    let mut fixture = Fixture::new(MACHINE_I386);
    fixture.layout.pe64 = false;
    fixture.layout.image_base = 0x1000_0000;
    let map = fixture.code_map(&[(0x1000 | 1, 0x200), (0x1200, 0x100)]);
    fixture.load_config_field(0x7c, 0x1000_0000 + u64::from(RDATA) + 0x200, 4);
    fixture.put32(RDATA + 0x200, 4);
    fixture.put32(RDATA + 0x204, map);
    fixture.put32(RDATA + 0x208, 2);
    fixture.put32(RDATA + 0x20c, 0x1000_3a00);
    let hybrid = fixture.parse();
    assert_eq!(hybrid.kind, HybridKind::ChpeX86);
    assert_eq!(
        hybrid
            .code_ranges
            .iter()
            .map(|range| range.architecture)
            .collect::<Vec<_>>(),
        [CodeArchitecture::Arm64, CodeArchitecture::X86]
    );
    assert_eq!(
        hybrid.pointers[0].field,
        "WowA64ExceptionHandlerFunctionPointer"
    );
    assert!(hybrid.x64_view.is_none());
}
