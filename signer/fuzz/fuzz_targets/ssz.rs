//! The hand-rolled SSZ merkleization helpers on arbitrary bytes. None may
//! panic, and merkleizing with the default limit must equal merkleizing
//! with the next power of two as an explicit limit.
#![no_main]

use dvtee::ssz;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // First byte picks the bit/byte bounds; the rest is the value.
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let max = usize::from(sel) * 8 + 1;

    let _ = ssz::bitlist(rest, max);
    let _ = ssz::bitvector(rest, max);
    let _ = ssz::byte_list(rest, max);
    let _ = ssz::progressive_bitlist(rest);
    let _ = ssz::progressive_list_packed(rest, rest.len().min(max));

    let chunks = ssz::pack(rest);
    let roots: Vec<ssz::Root> = chunks.clone();
    let _ = ssz::progressive_list(&roots);
    let _ = ssz::merkleize_progressive(&roots);
    if !chunks.is_empty() && chunks.len() <= 1 << 12 {
        let limit = chunks.len().next_power_of_two();
        assert_eq!(
            ssz::merkleize(&chunks, None),
            ssz::merkleize(&chunks, Some(limit)),
            "default limit differs from the next power of two"
        );
        let _ = ssz::mix_in_length(&ssz::merkleize(&chunks, None), rest.len());
    }
});
