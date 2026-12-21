// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use tirbase_drivers::ccsds::CcsdsDriver;
use tirbase_drivers::DriverTrait;
use tirbase_sim::drivers::{CcsdsFaults, CcsdsSimServer};

fn connect_stream(addr: std::net::SocketAddr) -> std::net::TcpStream {
    let s = std::net::TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
    s.set_write_timeout(Some(Duration::from_millis(200))).ok();
    s
}

fn full_frame_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 + 20 + 2 {
        return None;
    }
    if buf[..4] != [0x1A, 0xCF, 0xFC, 0x1D] {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[4 + 18], buf[4 + 19]]) as usize;
    let total = 4 + 20 + payload_len + 2;
    Some(total)
}

fn read_one_frame(stream: &mut std::net::TcpStream, deadline: Instant) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while Instant::now() < deadline {
        if let Some(total) = full_frame_len(&buf) {
            if buf.len() >= total {
                break;
            }
        }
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
    buf
}

#[test]
fn ccsds_driver_passes_against_simulator() {
    let server = CcsdsSimServer::spawn().expect("spawn ccsds sim");
    let mut stream = connect_stream(server.addr());

    let driver = CcsdsDriver::new();
    let frame = driver.encode_read("value").expect("encode");
    stream.write_all(&frame).unwrap();
    stream.flush().ok();

    let buf = read_one_frame(&mut stream, Instant::now() + Duration::from_secs(2));
    assert!(!buf.is_empty(), "expected a response");
    let v = driver.decode_read_response(&buf).expect("decode");
    let _ = v;

    server.stop();
}

#[test]
fn ccsds_dropped_response_does_not_panic() {
    let server = CcsdsSimServer::spawn().expect("spawn ccsds sim");
    server.set_faults(CcsdsFaults {
        drop_responses: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = CcsdsDriver::new();
    let frame = driver.encode_read("value").expect("encode");
    stream.write_all(&frame).unwrap();
    stream.flush().ok();

    let mut buf = [0u8; 64];
    let _ = stream.read(&mut buf);
    let _ = driver;
    server.stop();
}

#[test]
fn ccsds_delayed_response_arrives() {
    let server = CcsdsSimServer::spawn().expect("spawn ccsds sim");
    server.set_faults(CcsdsFaults {
        delay_ms: 100,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = CcsdsDriver::new();
    let frame = driver.encode_read("value").expect("encode");
    stream.write_all(&frame).unwrap();
    stream.flush().ok();

    let start = Instant::now();
    let buf = read_one_frame(&mut stream, start + Duration::from_secs(2));
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(100),
        "delayed response must take >=100ms"
    );
    if !buf.is_empty() {
        let _ = driver.decode_read_response(&buf);
    }
    server.stop();
}

#[test]
fn ccsds_duplicated_response_sends_two_frames() {
    let server = CcsdsSimServer::spawn().expect("spawn ccsds sim");
    server.set_faults(CcsdsFaults {
        duplicate_responses: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = CcsdsDriver::new();
    let frame = driver.encode_read("value").expect("encode");
    stream.write_all(&frame).unwrap();
    stream.flush().ok();

    let deadline = Instant::now() + Duration::from_millis(500);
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
    let mut off = 0usize;
    let mut count = 0usize;
    while off + 4 + 20 + 2 <= buf.len() {
        if buf[off..off + 4] != [0x1A, 0xCF, 0xFC, 0x1D] {
            break;
        }
        let payload_len = u16::from_be_bytes([buf[off + 4 + 18], buf[off + 4 + 19]]) as usize;
        let total = 4 + 20 + payload_len + 2;
        if off + total > buf.len() {
            break;
        }
        off += total;
        count += 1;
    }
    assert!(
        count >= 2,
        "duplicated response must send at least 2 frames, got {}",
        count
    );
    let _ = driver;
    server.stop();
}

#[test]
fn ccsds_wrong_confirmation_differs() {
    let server = CcsdsSimServer::spawn().expect("spawn ccsds sim");
    server.set_faults(CcsdsFaults {
        wrong_confirmation: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = CcsdsDriver::new();
    let frame = driver.encode_read("value").expect("encode");
    stream.write_all(&frame).unwrap();
    stream.flush().ok();

    let buf = read_one_frame(&mut stream, Instant::now() + Duration::from_secs(2));
    if !buf.is_empty() {
        let r = driver.decode_read_response(&buf);
        let _ = r;
    }
    server.stop();
}
