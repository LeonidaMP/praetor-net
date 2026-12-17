#![no_main]

use libfuzzer_sys::fuzz_target;
use pnet_core::proto::{decompress, DeltaSnapshot, Snapshot};
use pnet_core::proto10::StateDecoder;

fuzz_target!(|data: &[u8]| {
    let _ = Snapshot::decode(data);
    let _ = DeltaSnapshot::decode(data);
    // The compressed form carries its own length and run bounds.
    let _ = decompress(data);
    // Protocol 10: the input is a list of length-prefixed state frames, so the
    // fuzzer can build a base first and then damage the deltas against it.
    let mut decoder = StateDecoder::default();
    let mut rest = data;
    let mut now = 0;
    while let [low, high, tail @ ..] = rest {
        let len = u16::from_le_bytes([*low, *high]) as usize;
        let (frame, next) = tail.split_at(len.min(tail.len()));
        decoder.receive(frame, now);
        if let Some(state) = decoder.latest() {
            let _ = (state.to_snapshot(), state.to_npc_batch());
        }
        rest = next;
        now += 50;
    }
});
