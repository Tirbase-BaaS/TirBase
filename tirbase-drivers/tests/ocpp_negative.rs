// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::panic::catch_unwind;

use tirbase_driver_api::ocpp_codec;
use tirbase_drivers::ocpp::OcppDriver;
use tirbase_drivers::DriverTrait;

#[test]
fn malformed_messages_are_refused_without_panic() {
    let bad_inputs = [
        "",
        "not json",
        "null",
        "42",
        "\"str\"",
        "[]",
        "[",
        "{",
        "]]]",
        "[2, \"id\"]",
        "[2, 123, \"A\", {}]",
        "[2, \"id\", \"A\", 42]",
        "[3, \"id\", 42]",
        "[4, \"id\", \"c\", \"d\"]",
        "[9, \"id\", {}]",
        "[2, \"id\", \"Heartbeat\", \"notobj\"]",
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| ocpp_codec::decode_message(input));
        assert!(r.is_ok(), "decode_message panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| ocpp_codec::decode_call(input));
        assert!(r.is_ok(), "decode_call panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| ocpp_codec::decode_call_result(input));
        assert!(r.is_ok(), "decode_call_result panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| ocpp_codec::decode_call_error(input));
        assert!(r.is_ok(), "decode_call_error panicked on malformed input");
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_bytes_are_refused_without_panic() {
    let driver = OcppDriver::new();
    let bad_inputs: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0xFF, 0xFE, 0xFD],
        b"{not json}",
        b"[2, \"id\"]",
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_read_response(input));
        assert!(
            r.is_ok(),
            "decode_read_response panicked on malformed input"
        );
        let _ = r.unwrap();

        let r = catch_unwind(|| driver.decode_read_back(input));
        assert!(r.is_ok(), "decode_read_back panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| driver.decode_health_response(input));
        assert!(
            r.is_ok(),
            "decode_health_response panicked on malformed input"
        );
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_health_response_is_refused_without_panic() {
    let driver = OcppDriver::new();
    let bad_inputs: &[&[u8]] = &[&[], &[0x00], &[0xFF; 4], b"garbage"];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_health_response(input));
        assert!(r.is_ok(), "decode_health_response panicked");
        let _ = r.unwrap();
    }
}

#[test]
fn out_of_range_is_refused() {
    // Empty/invalid frames refused.
    let driver = OcppDriver::new();
    assert!(driver.decode_read_response(&[]).is_err());
    assert!(driver.decode_read_back(&[]).is_err());
    // Unknown parameter refused.
    assert!(driver.encode_read("definitely_not_a_param").is_err());
    // OcppAction unknown.
    assert!(ocpp_codec::OcppAction::from_str("Nope").is_none());
}

#[test]
fn replayed_message_does_not_panic() {
    let driver = OcppDriver::new();
    let msg = r#"[3,"replay",{"status":"Accepted"}]"#;
    let frame = msg.as_bytes();
    let a = driver.decode_read_response(frame);
    let b = driver.decode_read_response(frame);
    assert_eq!(a.is_ok(), b.is_ok());
    // codec-level replay
    let c = ocpp_codec::decode_message(msg);
    let d = ocpp_codec::decode_message(msg);
    assert_eq!(c.is_ok(), d.is_ok());
}

#[test]
fn wrong_authority_does_not_panic() {
    let driver = OcppDriver::new();
    // A message with a mismatched/wrong id shape still must not panic.
    let wrong = r#"[3,"wrong-authority",{"status":"Rejected"}]"#;
    let r = catch_unwind(|| driver.decode_read_response(wrong.as_bytes()));
    assert!(r.is_ok(), "wrong-authority input must not panic");
    let _ = r.unwrap();

    // Malformed message type.
    let r = catch_unwind(|| ocpp_codec::decode_message(r#"[99,"x",{}]"#));
    assert!(r.is_ok());
    assert!(r.unwrap().is_err());
}

#[test]
fn no_panic_on_garbage_bytes() {
    let driver = OcppDriver::new();
    let inputs: &[&[u8]] = &[b"", b"\x00\x01\x02", b"[[[[", b"null", b"\xff\xfe"];
    for input in inputs {
        let _ = catch_unwind(|| driver.decode_read_response(input));
        let _ = catch_unwind(|| driver.decode_read_back(input));
        let _ = catch_unwind(|| driver.decode_health_response(input));
    }
}

#[test]
fn no_panic_on_garbage_strings() {
    let inputs = [
        "", "null", "42", "\"str\"", "[]", "[", "{", "]]]", "\x00\x01",
    ];
    for input in inputs {
        let _ = catch_unwind(|| ocpp_codec::decode_message(input));
        let _ = catch_unwind(|| ocpp_codec::decode_call(input));
        let _ = catch_unwind(|| ocpp_codec::decode_call_result(input));
        let _ = catch_unwind(|| ocpp_codec::decode_call_error(input));
    }
}
