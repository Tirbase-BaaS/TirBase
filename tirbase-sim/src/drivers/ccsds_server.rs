// SPDX-License-Identifier: AGPL-3.0-only

//! Simulated CCSDS telecommand device (PV-10.7). A TCP server exchanging the
//! in-repo CCSDS subset, with injectable faults: dropped, delayed, duplicated
//! and reordered responses, and wrong confirmations.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tirbase_driver_api::ccsds_codec::{self, CcsdsTelecommand, CCSDS_TC_STATUS};

/// Fault configuration for the CCSDS simulator.
#[derive(Debug, Clone, Default)]
pub struct CcsdsFaults {
    pub drop_responses: bool,
    pub delay_ms: u64,
    pub duplicate_responses: bool,
    pub reorder: bool,
    pub wrong_confirmation: bool,
}

/// Handle to a running CCSDS simulator.
pub struct CcsdsSimServerHandle {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    faults: Arc<Mutex<CcsdsFaults>>,
}

impl CcsdsSimServerHandle {
    pub fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }
    pub fn faults(&self) -> Arc<Mutex<CcsdsFaults>> {
        Arc::clone(&self.faults)
    }
    pub fn set_faults(&self, f: CcsdsFaults) {
        *self.faults.lock().unwrap() = f;
    }
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for CcsdsSimServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct CcsdsSimServer;

impl CcsdsSimServer {
    pub fn spawn() -> std::io::Result<CcsdsSimServerHandle> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let faults = Arc::new(Mutex::new(CcsdsFaults::default()));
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
        Ok(CcsdsSimServerHandle { addr, stop, faults })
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
    let mut sync = [0u8; 4];
    match read_exact_or_eof(stream, &mut sync) {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(e) => return Err(e),
    }
    if sync != [0x1A, 0xCF, 0xFC, 0x1D] {
        return Ok(None);
    }
    // fixed part after sync: type(1)+cmd(4)+op(4)+role(1)+seq(8)+plen(2) = 20
    let mut fixed = [0u8; 20];
    if !read_exact_or_eof(stream, &mut fixed)? {
        return Ok(None);
    }
    let payload_len = u16::from_be_bytes([fixed[18], fixed[19]]) as usize;
    let mut frame = Vec::with_capacity(4 + 20 + payload_len + 2);
    frame.extend_from_slice(&sync);
    frame.extend_from_slice(&fixed);
    let mut rest = vec![0u8; payload_len + 2];
    if !read_exact_or_eof(stream, &mut rest)? {
        return Ok(None);
    }
    frame.extend_from_slice(&rest);
    Ok(Some(frame))
}

fn make_response(wrong: bool) -> Vec<u8> {
    let command_id: u32 = if wrong { 0 } else { 42 };
    let cmd = CcsdsTelecommand {
        message_type: CCSDS_TC_STATUS,
        command_id,
        operator_id: 7,
        role: 2,
        sequence: 12345,
        payload: vec![0xAA, 0xBB],
    };
    ccsds_codec::encode_frame(&cmd).unwrap_or_default()
}

fn handle_conn(
    mut stream: TcpStream,
    stop: Arc<AtomicBool>,
    faults: Arc<Mutex<CcsdsFaults>>,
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
            stream
                .set_read_timeout(Some(Duration::from_millis(300)))
                .ok();
            let mut batch: Vec<Vec<u8>> = vec![resp.clone()];
            if let Ok(Some(_)) = read_one_message(&mut stream) {
                let f2 = faults.lock().unwrap().clone();
                if !f2.drop_responses {
                    batch.push(make_response(f2.wrong_confirmation));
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

pub type CcsdsSimDevice = CcsdsSimServerHandle;
pub type CcsdsSim = CcsdsSimServer;
pub type CcsdsSimHandle = CcsdsSimServerHandle;
