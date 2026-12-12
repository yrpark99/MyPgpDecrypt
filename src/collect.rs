//! Gathers files from several simultaneous launches into one process.
//!
//! Explorer starts one process per selected file for a command-line verb ("%1").
//! The first process becomes the collector (named mutex) and listens on a named pipe;
//! the others hand over their file paths and exit. Once no new paths have arrived
//! for a short while, the collector decrypts everything in a single window.
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::FromRawHandle;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use windows::core::HSTRING;
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED, HANDLE};
use windows::Win32::Storage::FileSystem::PIPE_ACCESS_INBOUND;
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, WaitNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::CreateMutexW;

const MUTEX_NAME: &str = r"Local\MyPgpDecrypt-collect";
/// Collection ends when no new paths have arrived for this long.
const QUIET: Duration = Duration::from_millis(700);
/// Upper bound for the whole collection phase.
const MAX_COLLECT: Duration = Duration::from_secs(20);
/// How long a non-collector keeps trying to hand over its files before handling them itself.
const HANDOVER_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest message accepted from one client.
const MAX_MSG: u64 = 4 << 20;

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PIPE_BUSY: i32 = 231;

fn pipe_name() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let tag: String = format!("{domain}-{user}")
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' { c } else { '_' })
        .collect();
    format!(r"\\.\pipe\MyPgpDecrypt-collect-{tag}")
}

struct Mutex(HANDLE);

impl Drop for Mutex {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Some(mutex) if this process is now the collector.
fn try_become_collector() -> Option<Mutex> {
    let h = unsafe { CreateMutexW(None, false, &HSTRING::from(MUTEX_NAME)) }.ok()?;
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        let _ = unsafe { CloseHandle(h) };
        None
    } else {
        Some(Mutex(h))
    }
}

fn encode(files: &[PathBuf]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in files {
        for u in f.as_os_str().encode_wide().chain(std::iter::once(0)) {
            out.extend_from_slice(&u.to_le_bytes());
        }
    }
    out
}

fn decode(bytes: &[u8]) -> Vec<PathBuf> {
    let wide: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
    wide.split(|&u| u == 0)
        .filter(|s| !s.is_empty())
        .map(|s| PathBuf::from(OsString::from_wide(s)))
        .collect()
}

enum Send {
    Done,
    NoServer,
    Failed,
}

/// Write one message to the collector's pipe (waits while the pipe is busy).
fn send(name: &str, msg: &[u8]) -> Send {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match std::fs::OpenOptions::new().write(true).open(name) {
            Ok(mut f) => {
                return if f.write_all(msg).is_ok() { Send::Done } else { Send::Failed };
            }
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => return Send::NoServer,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                let _ = unsafe { WaitNamedPipeW(&HSTRING::from(name), 200) };
            }
            Err(_) => return Send::Failed,
        }
    }
}

/// Accept clients until `stop` is set; every non-empty message is passed on to `tx`.
fn serve(name: String, stop: Arc<AtomicBool>, tx: mpsc::Sender<Vec<PathBuf>>) {
    let wide = HSTRING::from(name.as_str());
    while !stop.load(Ordering::SeqCst) {
        let h = unsafe {
            CreateNamedPipeW(
                &wide,
                PIPE_ACCESS_INBOUND,
                PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                0,
                64 * 1024,
                0,
                None,
            )
        };
        if h.is_invalid() {
            return;
        }
        // SAFETY: `h` is a fresh handle we own; File closes it on drop.
        let pipe = unsafe { File::from_raw_handle(h.0 as _) };
        let connected = match unsafe { ConnectNamedPipe(h, None) } {
            Ok(()) => true,
            Err(e) => e.code() == ERROR_PIPE_CONNECTED.to_hresult(),
        };
        if !connected {
            continue;
        }
        let mut buf = Vec::new();
        // A closed client shows up as EOF.
        let _ = (&pipe).take(MAX_MSG).read_to_end(&mut buf);
        drop(pipe);
        let files = decode(&buf);
        if !files.is_empty() {
            let _ = tx.send(files);
        }
    }
}

/// Collect the files of all processes started together with this one.
/// Returns None when the files were handed over to another process (this one should exit),
/// otherwise the complete list to process here.
pub fn gather(files: Vec<PathBuf>) -> Option<Vec<PathBuf>> {
    let name = pipe_name();
    let start = Instant::now();
    let mutex = loop {
        if let Some(m) = try_become_collector() {
            break m;
        }
        match send(&name, &encode(&files)) {
            Send::Done => return None,
            // The collector is starting up or shutting down: retry until it is gone.
            Send::NoServer | Send::Failed if start.elapsed() < HANDOVER_TIMEOUT => {
                thread::sleep(Duration::from_millis(30));
            }
            _ => return Some(files),
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let server = {
        let (name, stop) = (name.clone(), stop.clone());
        thread::spawn(move || serve(name, stop, tx))
    };

    let mut all = files;
    let start = Instant::now();
    while start.elapsed() < MAX_COLLECT {
        match rx.recv_timeout(QUIET) {
            Ok(more) => all.extend(more),
            Err(_) => break,
        }
    }

    // Wake the server with an empty message so it sees `stop`, then take what is left.
    stop.store(true, Ordering::SeqCst);
    if let Send::Done | Send::NoServer = send(&name, &[]) {
        let _ = server.join();
    }
    all.extend(rx.try_iter().flatten());
    // Release the mutex only after the pipe is gone, so late starters become a new collector.
    drop(mutex);

    all.sort();
    all.dedup();
    Some(all)
}
