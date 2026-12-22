//! rc.9 H-01: the production responder-broker wire protocol must not accept a
//! transport-control `Shutdown` frame. The test binary links the library
//! without `cfg(test)`, so this exercises the same decoder a shipped daemon
//! runs.

use warden::priv_broker::{
    PrivMessage, PrivProtocolError, PRIV_HEADER_LEN, PRIV_PROTOCOL_MAGIC, PRIV_PROTOCOL_VERSION,
};

fn frame(kind: u16, request_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PRIV_HEADER_LEN + payload.len());
    out.extend_from_slice(&PRIV_PROTOCOL_MAGIC);
    out.extend_from_slice(&PRIV_PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[test]
fn production_decoder_rejects_test_only_shutdown_kind() {
    let wire = frame(3, 77, &[]);
    assert_eq!(
        PrivMessage::decode(&wire),
        Err(PrivProtocolError::UnknownKind(3)),
        "H-01: wire kind 3 (test-only Shutdown) must be unknown in production"
    );
}

#[test]
fn production_decoder_still_accepts_fixed_verbs() {
    let identity = frame(2, 9, &42u32.to_be_bytes());
    assert_eq!(
        PrivMessage::decode(&identity).expect("ReadProcIdentity decodes"),
        PrivMessage::ReadProcIdentity {
            request_id: 9,
            pid: 42
        }
    );

    let response = frame(4, 10, &[0, 0]);
    assert_eq!(
        PrivMessage::decode(&response).expect("Response decodes"),
        PrivMessage::Response {
            request_id: 10,
            code: warden::priv_broker::PrivResponseCode::Ok,
            data: Vec::new()
        }
    );
}
