// SPDX-License-Identifier: AGPL-3.0-only

//! Simulated OPC UA device (PV-10.7). A TCP server exchanging the in-repo
//! OPC UA binary subset, with injectable faults: dropped, delayed, duplicated
//! and reordered responses, and wrong confirmations.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tirbase_driver_api::opcua_codec::{self, OpcUaValue, STATUS_BAD, STATUS_GOOD};

/// Fault configuration for the OPC UA simulator.
#[derive(Debug, Clone, Default)]
pub struct OpcUaFaults {
    pub drop_responses: bool,
    pub delay_ms: u64,
    pub duplicate_responses: bool,
    pub reorder: bool,
    pub wrong_confirmation: bool,
}

/// Handle to a running OPC UA simulator.
pub struct OpcUaSimServerHandle {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    faults: Arc<Mutex<OpcUaFaults>>,
}

impl OpcUaSimServerHandle {
    pub fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }
    pub fn faults(&self) -> Arc<Mutex<OpcUaFaults>> {
        Arc::clone(&self.faults)
    }
    pub fn set_faults(&self, f: OpcUaFaults) {
        *self.faults.lock().unwrap() = f;
    }
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for OpcUaSimServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct OpcUaSimServer;

impl OpcUaSimServer {
    pub fn spawn() -> std::io::Result<OpcUaSimServerHandle> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let faults = Arc::new(Mutex::new(OpcUaFaults::default()));
        let stop_t = Arc::clone(&stop);
        let faults_t = Arc::clone(&faults);
        thread::spawn(move || {
            while !stop_t.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let s = Arc::clone(&stop_t);
                        let f = Arc::clone(&faults_t);
                        thread::spawn(move || {
                            let _ = handle_conn(stream, s, f);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(OpcUaSimServerHandle { addr, stop, faults })
    }
}

fn read_exact_or_eof(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut off = 0;
    while off < buf.len() {
        match stream.read(&mut buf[off..]) {
            Ok(0) => return Ok(false),
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn read_one_message(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    // Read 9-byte header: magic(4)+type(1)+len(4).
    let mut header = [0u8; 9];
    match read_exact_or_eof(stream, &mut header) {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if len > 1024 * 1024 {
        return Ok(None);
    }
    let mut frame = Vec::with_capacity(9 + len);
    frame.extend_from_slice(&header);
    let mut payload = vec![0u8; len];
    if !read_exact_or_eof(stream, &mut payload)? {
        return Ok(None);
    }
    frame.extend_from_slice(&payload);
    Ok(Some(frame))
}

fn make_response(frame: &[u8], wrong: bool) -> Vec<u8> {
    let (rid, nodes) = match opcua_codec::decode_read_request(frame) {
        Ok(x) => x,
        Err(_) => {
            // Try generic message decode for request_id.
            if let Ok(opcua_codec::OpcUaMessage::ReadRequest { request_id, nodes }) =
                opcua_codec::decode_message(frame)
            {
                (request_id, nodes)
            } else {
                (0, vec![])
            }
        }
    };
    let rid_out = if wrong { rid.wrapping_add(1) } else { rid };
    let status = if wrong { STATUS_BAD } else { STATUS_GOOD };
    let count = if nodes.is_empty() { 1 } else { nodes.len() };
    let results = vec![
        opcua_codec::DataValue {
            status,
            value: OpcUaValue::Int32(1),
        };
        count
    ];
    opcua_codec::encode_read_response(rid_out, &results).unwrap_or_default()
}

fn handle_conn(
    mut stream: TcpStream,
    stop: Arc<AtomicBool>,
    faults: Arc<Mutex<OpcUaFaults>>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    stream.set_write_timeout(Some(Duration::from_millis(200)))?;
    while !stop.load(Ordering::SeqCst) {
        let frame = match read_one_message(&mut stream) {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => return Err(e),
        };
        let f = faults.lock().unwrap().clone();

        if f.drop_responses {
            continue;
        }

        let resp = make_response(&frame, f.wrong_confirmation);

        if f.delay_ms > 0 {
            thread::sleep(Duration::from_millis(f.delay_ms));
        }

        if f.reorder {
            stream
                .set_read_timeout(Some(Duration::from_millis(300)))
                .ok();
            let mut batch: Vec<Vec<u8>> = vec![resp.clone()];
            if let Ok(Some(f2frame)) = read_one_message(&mut stream) {
                let f2 = faults.lock().unwrap().clone();
                if !f2.drop_responses {
                    batch.push(make_response(&f2frame, f2.wrong_confirmation));
                }
            }
            stream
                .set_read_timeout(Some(Duration::from_millis(200)))
                .ok();
            batch.reverse();
            for r in &batch {
                if f.duplicate_responses {
                    let _ = stream.write_all(r);
                }
                let _ = stream.write_all(r);
                let _ = stream.flush();
            }
            continue;
        }

        if f.duplicate_responses {
            let _ = stream.write_all(&resp);
        }
        let _ = stream.write_all(&resp);
        let _ = stream.flush();
    }
    Ok(())
}

// Type aliases for naming flexibility.
pub type OpcUaSimDevice = OpcUaSimServerHandle;
pub type OpcUaSim = OpcUaSimServer;
pub type OpcUaSimHandle = OpcUaSimServerHandle;
