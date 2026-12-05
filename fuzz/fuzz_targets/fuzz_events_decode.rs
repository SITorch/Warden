#![no_main]

use libfuzzer_sys::fuzz_target;
use warden::events::Event;

fuzz_target!(|data: &[u8]| {
    let _ = Event::decode(data);
});
