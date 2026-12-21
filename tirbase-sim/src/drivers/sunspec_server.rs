// SPDX-License-Identifier: AGPL-3.0-only

//! Simulated SunSpec device (PV-10.7). A Modbus TCP server preloaded with a
//! SunSpec register bank, with injectable faults: dropped, delayed, duplicated
//! and reordered responses, and wrong confirmations.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::drivers::modbus_server::{process_pdu, RegisterBank};

/// Build a register bank preloaded with a minimal SunSpec model list.
pub fn sunspec_register_bank() -> RegisterBank {
    let mut bank = RegisterBank::default();
    bank.set_holding(0, 0x5375);
    bank.set_holding(1, 0x6E53);
    bank.set_holding(2, 1);
    bank.set_holding(3, 2);
    bank.set_holding(4, 0x0001);
    bank.set_holding(5, 0x0002);
    bank.set_holding(6, 0xFFFF);
    bank.set_holding(7, 0);
    bank
}

/// Fault configuration for the SunSpec simulator.
#[derive(Debug, Clone, Default)]
pub struct SunSpecFaults {
    pub drop_responses: bool,
    pub delay_ms: u64,
    pub duplicate_responses: bool,
    pub reorder: bool,
    pub wrong_confirmation: bool,
}

/// Handle to a running SunSpec simulator.
pub struct SunSpecSimServerHandle {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    bank: Arc<Mutex<RegisterBank>>,
    faults: Arc<Mutex<SunSpecFaults>>,
}

impl SunSpecSimServerHandle {
    pub fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }
    pub fn bank(&self) -> Arc<Mutex<RegisterBank>> {
        Arc::clone(&self.bank)
    }
    pub fn faults(&self) -> Arc<Mutex<SunSpecFaults>> {
        Arc::clone(&self.faults)
    }
    pub fn set_faults(&self, f: SunSpecFaults) {
        *self.faults.lock().unwrap() = f;
    }
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for SunSpecSimServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct SunSpecSimServer;

impl SunSpecSimServer {
    pub fn spawn() -> std::io::Result<SunSpecSimServerHandle> {
        Self::spawn_with_bank(sunspec_register_bank())
    }
    pub fn spawn_with_bank(bank: RegisterBank) -> std::io::Result<SunSpecSimServerHandle> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let bank = Arc::new(Mutex::new(bank));
        let faults = Arc::new(Mutex::new(SunSpecFaults::default()));
        let stop_t = Arc::clone(&stop);
        let bank_t = Arc::clone(&bank);
        let faults_t = Arc::clone(&faults);
        thread::spawn(move || {
            while !stop_t.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let b = Arc::clone(&bank_t);
                        let s = Arc::clone(&stop_t);
                        let f = Arc::clone(&faults_t);
                        thread::spawn(move || {
                            let _ = handle_conn(stream, b, s, f);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(SunSpecSimServerHandle {
            addr,
            stop,
            bank,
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

fn read_one_request(stream: &mut TcpStream) -> std::io::Result<Option<(Vec<u8>, [u8; 7])>> {
    let mut mbap = [0u8; 7];
    match read_exact_or_eof(stream, &mut mbap) {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u16::from_be_bytes([mbap[4], mbap[5]]) as usize;
    if !(2..=260).contains(&len) {
        return Ok(None);
    }
    let mut rest = vec![0u8; len.saturating_sub(1)];
    if !read_exact_or_eof(stream, &mut rest)? {
        return Ok(None);
    }
    Ok(Some((rest, mbap)))
}

fn build_response(mbap: &[u8; 7], resp_pdu: &[u8]) -> Vec<u8> {
    let resp_len = (1 + resp_pdu.len()) as u16;
    let mut out = Vec::with_capacity(7 + resp_pdu.len());
    out.extend_from_slice(&mbap[0..2]);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&resp_len.to_be_bytes());
    out.push(mbap[6]);
    out.extend_from_slice(resp_pdu);
    out
}

fn handle_conn(
    mut stream: TcpStream,
    bank: Arc<Mutex<RegisterBank>>,
    stop: Arc<AtomicBool>,
    faults: Arc<Mutex<SunSpecFaults>>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    stream.set_write_timeout(Some(Duration::from_millis(200)))?;
    while !stop.load(Ordering::SeqCst) {
        let (req, mbap) = match read_one_request(&mut stream) {
            Ok(Some((r, m))) => (r, m),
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
        // Drop: no response.
        if f.drop_responses {
            continue;
        }
        let mut resp_pdu = process_pdu(&req, &bank);
        // Wrong confirmation.
        if f.wrong_confirmation
            && (resp_pdu.first() == Some(&0x06) || resp_pdu.first() == Some(&0x10))
        {
            if resp_pdu.len() >= 5 {
                resp_pdu[4] = resp_pdu[4].wrapping_add(1);
            }
        }
        let out = build_response(&mbap, &resp_pdu);

        // Delay.
        if f.delay_ms > 0 {
            thread::sleep(Duration::from_millis(f.delay_ms));
        }

        // Reorder: gather a second request if one arrives shortly.
        if f.reorder {
            stream
                .set_read_timeout(Some(Duration::from_millis(500)))
                .ok();
            let mut batch: Vec<Vec<u8>> = vec![out.clone()];
            if let Ok(Some((r2, m2))) = read_one_request(&mut stream) {
                let f2 = faults.lock().unwrap().clone();
                if !f2.drop_responses {
                    let mut rp = process_pdu(&r2, &bank);
                    if f2.wrong_confirmation
                        && (rp.first() == Some(&0x06) || rp.first() == Some(&0x10))
                    {
                        if rp.len() >= 5 {
                            rp[4] = rp[4].wrapping_add(1);
                        }
                    }
                    batch.push(build_response(&m2, &rp));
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

        // Normal send.
        if f.duplicate_responses {
            let _ = stream.write_all(&out);
        }
        let _ = stream.write_all(&out);
        let _ = stream.flush();
    }
    Ok(())
}

// Type aliases for naming flexibility.
pub type SunSpecSimDevice = SunSpecSimServerHandle;
pub type SunSpecSim = SunSpecSimServer;
pub type SunSpecDeviceSimulator = SunSpecSimServer;
pub type SunSpecSimHandle = SunSpecSimServerHandle;
