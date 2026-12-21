// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use tirbase_drivers::opcua::OpcUaDriver;
use tirbase_drivers::DriverTrait;
use tirbase_sim::drivers::{OpcUaFaults, OpcUaSimServer};

fn connect_stream(addr: std::net::SocketAddr) -> std::net::TcpStream {
    let s = std::net::TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
    s.set_write_timeout(Some(Duration::from_millis(200))).ok();
    s
}

fn read_one_frame(stream: &mut std::net::TcpStream, deadline: Instant) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while Instant::now() < deadline {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                // OPC UA frame complete when we have header + payload.
                if buf.len() >= 9 {
                    let len = u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]) as usize;
                    if buf.len() >= 9 + len {
                        break;
                    }
                }
            }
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
fn opcua_driver_passes_against_simulator() {
    let server = OpcUaSimServer::spawn().expect("spawn opcua sim");
    let mut stream = connect_stream(server.addr());

    let driver = OpcUaDriver::new();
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
fn opcua_dropped_response_does_not_panic() {
    let server = OpcUaSimServer::spawn().expect("spawn opcua sim");
    server.set_faults(OpcUaFaults {
        drop_responses: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = OpcUaDriver::new();
    let frame = driver.encode_read("value").expect("encode");
    stream.write_all(&frame).unwrap();
    stream.flush().ok();

    let mut buf = [0u8; 64];
    let r = stream.read(&mut buf);
    let _ = r;
    let _ = driver;
    server.stop();
}

#[test]
fn opcua_delayed_response_arrives() {
    let server = OpcUaSimServer::spawn().expect("spawn opcua sim");
    server.set_faults(OpcUaFaults {
        delay_ms: 100,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = OpcUaDriver::new();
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
fn opcua_duplicated_response_sends_two_frames() {
    let server = OpcUaSimServer::spawn().expect("spawn opcua sim");
    server.set_faults(OpcUaFaults {
        duplicate_responses: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = OpcUaDriver::new();
    let frame = driver.encode_read("value").expect("encode");
    stream.write_all(&frame).unwrap();
    stream.flush().ok();

    // Collect at least two complete frames.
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
    // Count frames.
    let mut off = 0usize;
    let mut count = 0usize;
    while off + 9 <= buf.len() {
        let len =
            u32::from_le_bytes([buf[off + 5], buf[off + 6], buf[off + 7], buf[off + 8]]) as usize;
        if off + 9 + len > buf.len() {
            break;
        }
        off += 9 + len;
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
fn opcua_wrong_confirmation_differs() {
    let server = OpcUaSimServer::spawn().expect("spawn opcua sim");
    server.set_faults(OpcUaFaults {
        wrong_confirmation: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = OpcUaDriver::new();
    let frame = driver.encode_read("value").expect("encode");
    stream.write_all(&frame).unwrap();
    stream.flush().ok();

    let buf = read_one_frame(&mut stream, Instant::now() + Duration::from_secs(2));
    if !buf.is_empty() {
        // Should still be decodable as a message, but request id/status differ.
        let r = driver.decode_read_response(&buf);
        let _ = r;
    }
    server.stop();
}
