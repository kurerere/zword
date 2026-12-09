use std::io::{self, Read, Seek, SeekFrom, Write};

use serde::{Deserialize, Serialize};

use super::{BLOCK_SIZE, CD_SYNC, DiscEntry, Layout, Record, invalid, read_at, unsupported};

pub(super) const BODY_OFFSET: u64 = 16;
const RAW_BYTES: usize = 2352;
const BODY_BYTES: u16 = 2336;
const SUBHEADER_END: usize = 24;
const AUDIO_FORM2: u8 = 0x24;
const FORM_AND_CONTENT: u8 = 0x2e;

/// The exact 2336-byte sector-body stream of a single CD-XA audio extent.
/// Frame bytes come from offset 16 of each successive 2352-byte disc sector.
/// Audio frames retain both subheaders and the trailer. Empty Mode 0 frames
/// retain their complete body, including padding. Output is encoded XA data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XaStream {
    pub sector_count: u32,
    pub bytes_per_sector: u16,
    /// Original file number, channel, submode and coding bytes.
    pub first_audio_subheader: [u8; 4],
}

impl XaStream {
    pub(super) fn inspect(
        reader: &mut (impl Read + Seek),
        record: &Record<'_>,
    ) -> io::Result<Self> {
        // ISO records describe the allocation in 2048-byte logical blocks
        // even when the allocated sectors carry 2336-byte XA stream bodies.
        if record.size == 0 || !record.size.is_multiple_of(BLOCK_SIZE as u64) {
            return Err(unsupported(
                "XA audio extent lacks a whole logical block count",
            ));
        }
        let sector_count = u32::try_from(record.size / BLOCK_SIZE as u64)
            .map_err(|_| invalid("XA audio extent exceeds the sector count range"))?;
        let mut header = [0; SUBHEADER_END];
        read_at(
            reader,
            Layout::Mode2Form1.sector_offset(record.data_lba),
            &mut header,
        )?;
        check_address(&header, record.data_lba)?;
        let first_audio_subheader = audio_subheader(&header, record.data_lba)?;
        Ok(Self {
            sector_count,
            bytes_per_sector: BODY_BYTES,
            first_audio_subheader,
        })
    }

    pub(super) fn output_size(&self) -> u64 {
        u64::from(self.sector_count) * u64::from(self.bytes_per_sector)
    }

    pub(super) fn copy(
        &self,
        reader: &mut (impl Read + Seek),
        start: u32,
        output: &mut impl Write,
    ) -> io::Result<u64> {
        let end = start
            .checked_add(self.sector_count)
            .ok_or_else(|| invalid("XA audio extent exceeds the LBA range"))?;
        reader.seek(SeekFrom::Start(Layout::Mode2Form1.sector_offset(start)))?;
        let mut sector = [0; RAW_BYTES];
        for lba in start..end {
            reader.read_exact(&mut sector)?;
            check_address(&sector, lba)?;
            let body = &sector[BODY_OFFSET as usize..];
            if sector[15] == 0 {
                if body.iter().any(|byte| *byte != 0) {
                    return Err(invalid(format!("nonzero Mode 0 XA padding at LBA {lba}")));
                }
            } else if audio_subheader(&sector, lba)?[0] != self.first_audio_subheader[0] {
                return Err(unsupported(format!(
                    "XA audio file number changes at LBA {lba}"
                )));
            }
            output.write_all(body)?;
        }
        Ok(self.output_size())
    }
}

fn audio_subheader(sector: &[u8], lba: u32) -> io::Result<[u8; 4]> {
    if sector[15] != 2 {
        return Err(unsupported(format!(
            "expected Mode 2 XA audio at LBA {lba}"
        )));
    }
    let subheader: [u8; 4] = sector[16..20].try_into().expect("XA subheader");
    if subheader != sector[20..24] {
        return Err(invalid(format!("Mode 2 subheaders differ at LBA {lba}")));
    }
    if subheader[2] & FORM_AND_CONTENT != AUDIO_FORM2 {
        return Err(unsupported(format!(
            "expected Form 2 XA audio at LBA {lba}"
        )));
    }
    Ok(subheader)
}

fn check_address(sector: &[u8], lba: u32) -> io::Result<()> {
    fn bcd(value: u64) -> u8 {
        (((value / 10) << 4) | (value % 10)) as u8
    }

    // The supported image starts at track index 1. Raw sector addresses
    // include the standard 150-frame lead-in ahead of logical block zero.
    let absolute_frame = u64::from(lba) + 150;
    let minutes = absolute_frame / (60 * 75);
    let expected = [
        bcd(minutes),
        bcd((absolute_frame / 75) % 60),
        bcd(absolute_frame % 75),
    ];
    if minutes > 99 || sector[..12] != CD_SYNC || sector[12..15] != expected {
        return Err(invalid(format!("invalid XA sector address at LBA {lba}")));
    }
    Ok(())
}

/// Prevent a raw XA output range from capturing a separately cataloged file or
/// directory. An interleaved neighbor is conservatively checked with its gaps.
pub(super) struct ExtentGuard {
    record_offset: u64,
    start: u64,
    end: u64,
}

impl ExtentGuard {
    pub(super) fn new(entry: &DiscEntry, stream: &XaStream) -> Self {
        let start = u64::from(entry.data_lba);
        Self {
            record_offset: entry.record_offset,
            start,
            end: start + u64::from(stream.sector_count),
        }
    }

    pub(super) fn check(&self, record_offset: u64, other: &Record<'_>) -> io::Result<()> {
        if record_offset == self.record_offset || other.volume_sequence != 1 {
            return Ok(());
        }
        let logical_blocks = other.size.div_ceil(BLOCK_SIZE as u64);
        let gaps = logical_blocks.saturating_sub(1) / u64::from(other.file_unit_size.max(1));
        let start = u64::from(other.extent_lba);
        let end = u64::from(other.data_lba)
            + logical_blocks
            + gaps * u64::from(other.interleave_gap_size);
        if start < end && self.start < end && start < self.end {
            return Err(unsupported(format!(
                "XA audio extent overlaps the catalog record at {record_offset:#x}"
            )));
        }
        Ok(())
    }
}
