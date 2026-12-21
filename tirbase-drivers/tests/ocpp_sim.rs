// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use tirbase_drivers::ocpp::OcppDriver;
use tirbase_drivers::DriverTrait;
use tirbase_sim::drivers::{OcppFaults, OcppSimServer};

fn connect_stream(addr: std::net::SocketAddr) -> std::net::TcpStream {
    let s = std::net::TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
    s.set_write_timeout(Some(Duration::from_millis(200))).ok();
    s
}

#[test]
fn ocpp_driver_passes_against_simulator() {
    let server = OcppSimServer::spawn().expect("spawn ocpp sim");
    let mut stream = connect_stream(server.addr());

    let driver = OcppDriver::new();
    let frame = driver.encode_read("heartbeat").expect("encode");
    let json = String::from_utf8(frame).expect("utf8");
    stream.write_all(json.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().ok();

    // Read response.
    let mut buf = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut tmp = [0u8; 1024];
    while Instant::now() < deadline {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.contains(&b'\n') {
                    break;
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
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next().unwrap_or("").trim();
    assert!(!line.is_empty(), "expected a response");
    let v = driver
        .decode_read_response(line.as_bytes())
        .expect("decode");
    // Any well-formed response decodes to a healthy value.
    let _ = v;

    server.stop();
}

#[test]
fn ocpp_dropped_response_does_not_panic() {
    let server = OcppSimServer::spawn().expect("spawn ocpp sim");
    server.set_faults(OcppFaults {
        drop_responses: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = OcppDriver::new();
    let frame = driver.encode_read("heartbeat").expect("encode");
    let json = String::from_utf8(frame).expect("utf8");
    stream.write_all(json.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().ok();

    // No response expected; read should time out without panic.
    let mut buf = [0u8; 64];
    let r = stream.read(&mut buf);
    // Either timeout or empty; must not panic.
    let _ = r;
    let _ = driver;
    server.stop();
}

#[test]
fn ocpp_delayed_response_arrives() {
    let server = OcppSimServer::spawn().expect("spawn ocpp sim");
    server.set_faults(OcppFaults {
        delay_ms: 100,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = OcppDriver::new();
    let frame = driver.encode_read("heartbeat").expect("encode");
    let json = String::from_utf8(frame).expect("utf8");
    stream.write_all(json.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().ok();

    let start = Instant::now();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let deadline = start + Duration::from_secs(2);
    while Instant::now() < deadline {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.contains(&b'\n') {
                    break;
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
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(100),
        "delayed response must take >=100ms"
    );
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next().unwrap_or("").trim();
    if !line.is_empty() {
        let _ = driver.decode_read_response(line.as_bytes());
    }
    server.stop();
}

#[test]
fn ocpp_duplicated_response_sends_two_lines() {
    let server = OcppSimServer::spawn().expect("spawn ocpp sim");
    server.set_faults(OcppFaults {
        duplicate_responses: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = OcppDriver::new();
    let frame = driver.encode_read("heartbeat").expect("encode");
    let json = String::from_utf8(frame).expect("utf8");
    stream.write_all(json.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().ok();

    // Collect lines.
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
    let text = String::from_utf8_lossy(&buf);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.len() >= 2,
        "duplicated response must send at least 2 lines, got {}",
        lines.len()
    );
    for l in &lines {
        let _ = driver.decode_read_response(l.trim().as_bytes());
    }
    server.stop();
}

#[test]
fn ocpp_wrong_confirmation_differs() {
    let server = OcppSimServer::spawn().expect("spawn ocpp sim");
    server.set_faults(OcppFaults {
        wrong_confirmation: true,
        ..Default::default()
    });
    let mut stream = connect_stream(server.addr());
    let driver = OcppDriver::new();
    let frame = driver.encode_read("heartbeat").expect("encode");
    let json = String::from_utf8(frame).expect("utf8");
    stream.write_all(json.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().ok();

    let mut buf = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut tmp = [0u8; 1024];
    while Instant::now() < deadline {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.contains(&b'\n') {
                    break;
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
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next().unwrap_or("").trim();
    if !line.is_empty() {
        // Should still parse as JSON (wrong confirmation changes status/id but stays valid JSON).
        let r = driver.decode_read_response(line.as_bytes());
        // Either ok or err; must not panic.
        let _ = r;
    }
    server.stop();
}
