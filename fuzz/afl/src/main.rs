use warden::dpi_meta::{decode_dpi_frame, parse_dns_message, parse_tls_client_hello};
use warden::events::RawEvent;
use warden::net_snap::{parse_table, Table};

fn main() {
    afl::fuzz!(|data: &[u8]| {
        if data.is_empty() {
            return;
        }
        // Dispatch by first byte or run all wire decoders aggressively
        let _ = RawEvent::decode(data);
        let _ = parse_tls_client_hello(data);
        let _ = parse_dns_message(data);
        let _ = decode_dpi_frame(data, 1_000_000_000);
        if let Ok(text) = std::str::from_utf8(data) {
            let _ = parse_table(text, Table::Tcp4);
            let _ = parse_table(text, Table::Tcp6);
            let _ = parse_table(text, Table::Udp4);
            let _ = parse_table(text, Table::Udp6);
        }
    });
}
