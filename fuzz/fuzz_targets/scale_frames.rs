#![no_main]

use libfuzzer_sys::fuzz_target;
use pnet_core::proto::PFrame;
use pnet_core::session::decode_rel_sack;
use pnet_core::shard::decode_transfer;

fuzz_target!(|data: &[u8]| {
    // The scale-out frames come off the network: prioritized snapshots and
    // transfer orders (server to client), selective acks (both ways). Each
    // parser must reject any input without panicking.
    let _ = PFrame::decode(data);
    let _ = decode_rel_sack(data);
    let _ = decode_transfer(data);
});
