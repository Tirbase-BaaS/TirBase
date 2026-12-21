// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use tirbase_driver_api::sunspec_codec;
use tirbase_drivers::sunspec::SunSpecDriver;
use tirbase_drivers::{DriverTrait, ModbusTcpClient};
use tirbase_sim::drivers::{SunSpecFaults, SunSpecSimServer};
use tirbase_types::FixedPointValue;

fn wall_clock() -> impl Fn() -> u64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_millis() as u64
}

fn connect_stream(addr: std::net::SocketAddr) -> std::net::TcpStream {
    let s = std::net::TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_millis(100))).ok();
    s.set_write_timeout(Some(Duration::from_millis(100))).ok();
    s
}

fn read_request_frame(start: u16, count: u16, txn: u16) -> Vec<u8> {
    let mut pdu = vec![0x03u8];
    pdu.extend_from_slice(&start.to_be_bytes());
    pdu.extend_from_slice(&count.to_be_bytes());
    let len = (1 + pdu.len()) as u16;
    let mut frame = Vec::new();
    frame.extend_from_slice(&txn.to_be_bytes());
    frame.extend_from_slice(&[0u8, 0]);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.push(1); // unit id
    frame.extend_from_slice(&pdu);
    frame
}

fn collect_frames(stream: &mut std::net::TcpStream, timeout: Duration) -> Vec<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while Instant::now() < deadline {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
    // Parse MBAP frames.
    let mut frames = Vec::new();
    let mut i = 0;
    while i + 7 <= buf.len() {
        let len = u16::from_be_bytes([buf[i + 4], buf[i + 5]]) as usize;
        let total = 6 + len; // mbap(6)+len includes unit id? MBAP length field counts bytes after it (unit+PDU). total frame = 6 + length? Actually MBAP header is 7 bytes (incl unit). length field = unit(1)+PDU. So frame size = 6 + length? Header 6 (txn2+proto2+len2) + unit1 + pdu = 7 + pdu. length = 1 + pdu.len. So frame = 6 + length. Yes.
        if i + total > buf.len() {
            break;
        }
        frames.push(buf[i..i + total].to_vec());
        i += total;
    }
    frames
}

#[test]
fn sunspec_driver_passes_against_simulator() {
    let server = SunSpecSimServer::spawn().expect("spawn sunspec sim");
    let clock = std::sync::Arc::new(wall_clock());
    let mut client = ModbusTcpClient::new(
        connect_stream(server.addr()),
        1,
        Duration::from_secs(2),
        clock,
    );
    let regs = client.read_holding_registers(0, 8).expect("read");
    assert_eq!(regs[0], 0x5375);
    assert_eq!(regs[1], 0x6E53);
    let models = sunspec_codec::decode_models(&regs).expect("decode models");
    assert_eq!(models.len(), 1);
    assert_eq!(models[0].id, 1);

    let driver = SunSpecDriver::new();
    let mut resp_pdu = vec![0x03u8, (regs.len() * 2) as u8];
    for r in &regs {
        resp_pdu.extend_from_slice(&r.to_be_bytes());
    }
    let mut frame = vec![0x00, 0x01, 0x00, 0x00];
    let len = (1 + resp_pdu.len()) as u16;
    frame.extend_from_slice(&len.to_be_bytes());
    frame.push(1);
    frame.extend_from_slice(&resp_pdu);
    let v = driver.decode_read_response(&frame).expect("decode");
    assert_eq!(v, FixedPointValue::new(0x0001, 0, 0));

    server.stop();
}

#[test]
fn sunspec_dropped_response_times_out() {
    let server = SunSpecSimServer::spawn().expect("spawn sunspec sim");
    server.set_faults(SunSpecFaults {
        drop_responses: true,
        ..Default::default()
    });
    let clock = std::sync::Arc::new(wall_clock());
    let mut client = ModbusTcpClient::new(
        connect_stream(server.addr()),
        1,
        Duration::from_millis(100),
        clock,
    );
    let res = client.read_holding_registers(0, 8);
    assert!(res.is_err(), "dropped response must time out");
    server.stop();
}

#[test]
fn sunspec_delayed_response_takes_longer() {
    let server = SunSpecSimServer::spawn().expect("spawn sunspec sim");
    server.set_faults(SunSpecFaults {
        delay_ms: 100,
        ..Default::default()
    });
    let clock = std::sync::Arc::new(wall_clock());
    let mut client = ModbusTcpClient::new(
        connect_stream(server.addr()),
        1,
        Duration::from_secs(2),
        clock,
    );
    let start = Instant::now();
    let regs = client.read_holding_registers(0, 8).expect("delayed read");
    let elapsed = start.elapsed();
    assert_eq!(regs[0], 0x5375);
    assert!(
        elapsed >= Duration::from_millis(100),
        "delayed response must take at least 100ms, took {:?}",
        elapsed
    );
    server.stop();
}

#[test]
fn sunspec_duplicated_response_sends_two_frames() {
    let server = SunSpecSimServer::spawn().expect("spawn sunspec sim");
    server.set_faults(SunSpecFaults {
        duplicate_responses: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let req = read_request_frame(0, 8, 1);
    stream.write_all(&req).expect("write");
    stream.flush().ok();
    let frames = collect_frames(&mut stream, Duration::from_millis(300));
    assert_eq!(
        frames.len(),
        2,
        "duplicated response must send two frames, got {}",
        frames.len()
    );
    server.stop();
}

#[test]
fn sunspec_reordered_responses_change_order() {
    let server = SunSpecSimServer::spawn().expect("spawn sunspec sim");
    server.set_faults(SunSpecFaults {
        reorder: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    // Two requests with different counts -> different frame sizes.
    let req_a = read_request_frame(0, 8, 1); // big response
    let req_b = read_request_frame(0, 1, 2); // small response
    stream.write_all(&req_a).expect("write a");
    stream.write_all(&req_b).expect("write b");
    stream.flush().ok();
    let frames = collect_frames(&mut stream, Duration::from_millis(2000));
    assert_eq!(
        frames.len(),
        2,
        "expected two responses, got {}",
        frames.len()
    );
    // In normal order, big (req_a) would come first. Reversed means small first.
    let first_len = frames[0].len();
    let second_len = frames[1].len();
    assert!(
        first_len < second_len,
        "reordered: smaller response should arrive first (first={}, second={})",
        first_len,
        second_len
    );
    server.stop();
}

#[test]
fn sunspec_wrong_confirmation_differs() {
    let server = SunSpecSimServer::spawn().expect("spawn sunspec sim");
    server.set_faults(SunSpecFaults {
        wrong_confirmation: true,
        ..Default::default()
    });
    let clock = std::sync::Arc::new(wall_clock());
    let mut client = ModbusTcpClient::new(
        connect_stream(server.addr()),
        1,
        Duration::from_secs(2),
        clock,
    );
    let write_res = client.write_single_register(0, 42);
    assert!(write_res.is_err(), "wrong confirmation must be detected");
    let regs = client.read_holding_registers(0, 1).expect("read");
    assert_eq!(regs[0], 42);
    server.stop();
}
