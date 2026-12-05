#![no_main]

use libfuzzer_sys::fuzz_target;
use warden::events::RawEvent;

fuzz_target!(|data: &[u8]| {
    let _ = RawEvent::decode(data);
});
