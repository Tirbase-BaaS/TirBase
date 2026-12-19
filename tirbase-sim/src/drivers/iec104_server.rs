// SPDX-License-Identifier: AGPL-3.0-only

//! Simulated IEC 60870-5-104 device (PV-10.7). A TCP server exchanging the
//! in-repo IEC 104 subset, with injectable faults: dropped, delayed,
//! duplicated and reordered responses, and wrong confirmations.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tirbase_driver_api::iec104_codec::{self, Iec104Apdu, Iec104Asdu, Iec104InformationObject, Iec104Value, ReadOnlyValue};

/// Fault configuration for the IEC 104 simulator.
#[derive(Debug, Clone, Default)]
pub struct Iec104Faults {
    pub drop_responses: bool,
    pub delay_ms: u64,
    pub duplicate_responses: bool,
    pub reorder: bool,
    pub wrong_confirmation: bool,
}

/// Handle to a running IEC 104 simulator.
pub struct Iec104SimServerHandle {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    faults: Arc<Mutex<Iec104Faults>>,
}

impl Iec104SimServerHandle {
    pub fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }
    pub fn faults(&self) -> Arc<Mutex<Iec104Faults>> {
        Arc::clone(&self.faults)
    }
    pub fn set_faults(&self, f: Iec104Faults) {
        *self.faults.lock().unwrap() = f;
    }
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for Iec104SimServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct Iec104SimServer;

impl Iec104SimServer {
    pub fn spawn() -> std::io::Result<Iec104SimServerHandle> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let faults = Arc::new(Mutex::new(Iec104Faults::default()));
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
        Ok(Iec104SimServerHandle {
            addr,
            stop,
            faults,
        })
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
    let mut header = [0u8; 2];
    match read_exact_or_eof(stream, &mut header) {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = header[1] as usize;
    if len < 4 || len > 253 {
        return Ok(None);
    }
    let mut frame = Vec::with_capacity(2 + len);
    frame.extend_from_slice(&header);
    let mut rest = vec![0u8; len];
    if !read_exact_or_eof(stream, &mut rest)? {
        return Ok(None);
    }
    frame.extend_from_slice(&rest);
    Ok(Some(frame))
}

fn make_response(wrong: bool) -> Vec<u8> {
    let value: i16 = if wrong { 0 } else { 1 };
    let asdu = Iec104Asdu {
        type_id: iec104_codec::TI_MEASURED_NORMALIZED,
        vsq: 1,
        cause: 3,
        originator: 0,
        common_address: 1,
        objects: vec![Iec104InformationObject {
            address: 10,
            value: Iec104Value::ReadOnly(ReadOnlyValue::MeasuredNormalized {
                value,
                quality: 0,
            }),
        }],
    };
    let apdu = Iec104Apdu::I {
        send_seq: 0,
        recv_seq: 0,
        asdu: Some(asdu),
    };
    iec104_codec::encode_apdu(&apdu).unwrap_or_default()
}

fn handle_conn(
    mut stream: TcpStream,
    stop: Arc<AtomicBool>,
    faults: Arc<Mutex<Iec104Faults>>,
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
        let _ = frame;
        let f = faults.lock().unwrap().clone();

        if f.drop_responses {
            continue;
        }

        let resp = make_response(f.wrong_confirmation);

        if f.delay_ms > 0 {
            thread::sleep(Duration::from_millis(f.delay_ms));
        }

        if f.reorder {
            stream.set_read_timeout(Some(Duration::from_millis(300))).ok();
            let mut batch: Vec<Vec<u8>> = vec![resp.clone()];
            if let Ok(Some(_)) = read_one_message(&mut stream) {
                let f2 = faults.lock().unwrap().clone();
                if !f2.drop_responses {
                    batch.push(make_response(f2.wrong_confirmation));
                }
            }
            stream.set_read_timeout(Some(Duration::from_millis(200))).ok();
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

pub type Iec104SimDevice = Iec104SimServerHandle;
pub type Iec104Sim = Iec104SimServer;
pub type Iec104SimHandle = Iec104SimServerHandle;
