// SPDX-License-Identifier: AGPL-3.0-only

//! Simulated OCPP device (PV-10.7). A TCP server exchanging OCPP-J JSON
//! messages, with injectable faults: dropped, delayed, duplicated and reordered
//! responses, and wrong confirmations.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Fault configuration for the OCPP simulator.
#[derive(Debug, Clone, Default)]
pub struct OcppFaults {
    pub drop_responses: bool,
    pub delay_ms: u64,
    pub duplicate_responses: bool,
    pub reorder: bool,
    pub wrong_confirmation: bool,
}

/// Handle to a running OCPP simulator.
pub struct OcppSimServerHandle {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    faults: Arc<Mutex<OcppFaults>>,
}

impl OcppSimServerHandle {
    pub fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }
    pub fn faults(&self) -> Arc<Mutex<OcppFaults>> {
        Arc::clone(&self.faults)
    }
    pub fn set_faults(&self, f: OcppFaults) {
        *self.faults.lock().unwrap() = f;
    }
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for OcppSimServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct OcppSimServer;

impl OcppSimServer {
    pub fn spawn() -> std::io::Result<OcppSimServerHandle> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let faults = Arc::new(Mutex::new(OcppFaults::default()));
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
        Ok(OcppSimServerHandle { addr, stop, faults })
    }
}

fn make_response(req: &str, wrong: bool) -> String {
    // Parse request to extract id and action.
    let v: serde_json::Value = serde_json::from_str(req).unwrap_or(serde_json::json!([]));
    let arr = v.as_array();
    let id = arr
        .and_then(|a| a.get(1))
        .and_then(|x| x.as_str())
        .unwrap_or("0")
        .to_string();
    let action = arr
        .and_then(|a| a.get(2))
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let payload = if wrong {
        serde_json::json!({"status": "Rejected"})
    } else if action == "Heartbeat" || action == "BootNotification" {
        serde_json::json!({})
    } else {
        serde_json::json!({"status": "Accepted"})
    };
    // Wrong confirmation also mangles the id for some cases.
    let rid = if wrong { format!("{id}-wrong") } else { id };
    format!("[3,\"{rid}\",{payload}]", payload = payload)
}

fn read_one_line(stream: &mut TcpStream) -> std::io::Result<Option<String>> {
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => Ok(None),
        Ok(_) => {
            let trimmed = line.trim().to_string();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn handle_conn(
    mut stream: TcpStream,
    stop: Arc<AtomicBool>,
    faults: Arc<Mutex<OcppFaults>>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    stream.set_write_timeout(Some(Duration::from_millis(200)))?;
    while !stop.load(Ordering::SeqCst) {
        // Read a request line.
        let req = match read_one_line(&mut stream) {
            Ok(Some(r)) => r,
            Ok(None) => {
                // No data yet; loop.
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(_) => return Ok(()),
        };
        let f = faults.lock().unwrap().clone();

        if f.drop_responses {
            continue;
        }

        let resp = make_response(&req, f.wrong_confirmation);

        if f.delay_ms > 0 {
            thread::sleep(Duration::from_millis(f.delay_ms));
        }

        if f.reorder {
            // Try to read a second request quickly.
            stream
                .set_read_timeout(Some(Duration::from_millis(300)))
                .ok();
            let mut second: Option<String> = None;
            // Attempt read_line via a clone.
            let mut r2 = BufReader::new(stream.try_clone()?);
            let mut line2 = String::new();
            if r2.read_line(&mut line2).ok().filter(|&n| n > 0).is_some() {
                let t = line2.trim().to_string();
                if !t.is_empty() {
                    second = Some(t);
                }
            }
            stream
                .set_read_timeout(Some(Duration::from_millis(200)))
                .ok();

            let mut batch = vec![resp];
            if let Some(req2) = second {
                let f2 = faults.lock().unwrap().clone();
                let resp2 = make_response(&req2, f2.wrong_confirmation);
                batch.push(resp2);
            }
            batch.reverse();
            for r in &batch {
                if f.duplicate_responses {
                    let _ = stream.write_all(r.as_bytes());
                    let _ = stream.write_all(b"\n");
                }
                let _ = stream.write_all(r.as_bytes());
                let _ = stream.write_all(b"\n");
                let _ = stream.flush();
            }
            continue;
        }

        if f.duplicate_responses {
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(b"\n");
        }
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(b"\n");
        let _ = stream.flush();
    }
    Ok(())
}

// Type aliases for naming flexibility.
pub type OcppSimDevice = OcppSimServerHandle;
pub type OcppSim = OcppSimServer;
pub type OcppSimHandle = OcppSimServerHandle;
