#![no_main]
//! `pavise lock`: link map parsing, pointer slots and chained fixups, and
//! tracing references to Apple APIs back to a module.
//!
//! The input is a link map followed by a Mach-O; the magic number splits them.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use pavise::binary::linkmap::LinkMap;
use pavise::capability::{table::Table, trace};

static TABLE: LazyLock<Table> = LazyLock::new(|| Table::embedded().unwrap());

fuzz_target!(|data: &[u8]| {
    let split = data
        .windows(4)
        .position(|w| w == [0xCF, 0xFA, 0xED, 0xFE])
        .unwrap_or(0);
    let (map, macho) = data.split_at(split);
    let map = LinkMap::parse(map).ok();
    let _ = trace::text_range(macho);
    let _ = trace::uses(macho, &TABLE, map.as_ref());
});
