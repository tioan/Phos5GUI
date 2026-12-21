//! Direct NG queries on a `ble:` port, relayed through a `proxmark3` client.
//!
//! The GUI has no BLE stack: the client already speaks BLE (CoreBluetooth on
//! macOS, BlueZ on Linux) and the BWM takes one BLE client at a time. So the
//! PM5 panels' own NG frames do not open the link themselves. Each frame is
//! handed to the client, which sends it over its link and prints the reply,
//! and the reply is turned back into a normal NG response frame. The callers
//! in `ng_protocol` keep writing and reading frames like on any other
//! transport and never learn the difference.
//!
//! The relay is a small Lua script (`-l` for a one-shot client, `script run`
//! in a session). The client's Lua
//! binding sends a command with `core.SendCommandNG` and returns the reply
//! with `core.WaitForResponseTimeout`; there is no other client command that
//! carries an arbitrary NG frame and gives the binary reply back.
//!
//! The relay prefers the persistent client session. While a session holds the
//! BLE link (the BWM serves one client), the frame goes through it as
//! `script run phos5gui-ng.lua ...`, so the PM5 panels keep working next to
//! the session and nothing reconnects. Only with no session a one-shot client
//! process is started for the frame.
//!
//! Everything is serialized: callers hold the per-port lock (all `ble:` ports
//! share one, see `transport::lock_key`), this module adds a process-wide lock
//! around every exchange, the session runs one command at a time, and a
//! one-shot client is refused while a session holds the link (see
//! `transport::require_ble_link_free`).
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::error::AppError;
use crate::probe::ng_protocol::{build_ng_response, parse_ng_request};
use crate::probe::transport;

/// File name of the relay script, written into the dumps directory.
const SCRIPT_NAME: &str = "phos5gui-ng.lua";

/// Line prefix of a reply, followed by `<cmd> <status> <reason> <hex|->`.
const REPLY_MARKER: &str = "PM5NG ";

/// Line prefix of a failure, followed by a message.
const ERROR_MARKER: &str = "PM5NG-ERR ";

/// Relay script. `args` is set by the client to `<cmd> <hex|-> <wait_ms>`.
///
/// The reply of `core.WaitForResponseTimeout` is the client's response struct
/// copied field by field: cmd (u16), length (u16), magic (u32), status (i8),
/// reason (i8), crc (u16), then the data. Only the fixed 12-byte head and
/// `length` bytes of data are read, so the size of the data buffer behind it
/// does not matter.
const SCRIPT: &str = r#"-- Relays one NG frame for Phos5GUI over the client's own link.
local cmd, hex, wait = args:match('^(%d+) (%S+) (%d+)$')
if not cmd then
  print('PM5NG-ERR bad arguments')
  return
end
if hex == '-' then hex = '' end
local sent, send_err = core.SendCommandNG(tonumber(cmd), hex)
if not sent then
  print('PM5NG-ERR ' .. tostring(send_err))
  return
end
local resp, wait_err = core.WaitForResponseTimeout(tonumber(cmd), tonumber(wait))
if not resp then
  print('PM5NG-ERR ' .. tostring(wait_err))
  return
end
local function u16(i) return resp:byte(i) + resp:byte(i + 1) * 256 end
local function s8(i)
  local b = resp:byte(i)
  if b > 127 then b = b - 256 end
  return b
end
local length = u16(3)
local data = '-'
if length > 0 then
  data = (resp:sub(13, 12 + length):gsub('.', function(c) return string.format('%02x', c:byte()) end))
end
print(string.format('PM5NG %d %d %d %s', u16(1), s8(9), s8(10), data))
"#;

/// Time for the client to scan, connect and run its own start-up probe before
/// the frame is even sent. Added to the caller's reply timeout.
const CONNECT_ALLOWANCE: Duration = Duration::from_secs(20);

/// One frame to relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub cmd: u16,
    pub payload: Vec<u8>,
    /// How long the client waits for the device's reply.
    pub wait: Duration,
}

/// The decoded reply the relay script prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub cmd: u16,
    pub status: i8,
    pub reason: i8,
    pub data: Vec<u8>,
}

/// The persistent client session, as far as the relay needs it: run one line
/// and return the output up to the next prompt. It blocks the calling thread
/// until the session has answered, so it must not be called from an async task.
pub trait SessionSender: Send + Sync {
    fn send(&self, line: &str) -> Result<String, AppError>;
}

/// The session that currently holds the BLE link, if any. Set when a BLE
/// session starts, cleared when it stops or its client dies.
static SESSION: Mutex<Option<Arc<dyn SessionSender>>> = Mutex::new(None);

/// Register (or clear) the session the relay sends through.
pub fn set_session_sender(sender: Option<Arc<dyn SessionSender>>) {
    *SESSION.lock().unwrap_or_else(|e| e.into_inner()) = sender;
}

pub(crate) fn session_sender() -> Option<Arc<dyn SessionSender>> {
    SESSION.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The client command that runs the relay script for one request inside a
/// session. Same arguments as `client_args` passes after `--`.
pub fn session_command(request: &Request) -> String {
    format!(
        "script run {SCRIPT_NAME} {} {} {}",
        request.cmd,
        payload_arg(&request.payload),
        request.wait.as_millis()
    )
}

fn payload_arg(payload: &[u8]) -> String {
    if payload.is_empty() {
        "-".to_string()
    } else {
        encode_hex(payload)
    }
}

/// Runs the client for one request and returns what it printed.
pub trait ClientRunner: Send {
    fn run(
        &mut self,
        port: &str,
        request: &Request,
        deadline: Duration,
    ) -> Result<String, AppError>;
}

/// Arguments of the client process: the port, flush after every print, the
/// relay script and its parameters. The port is validated by the caller; the
/// other values are numbers and hex.
pub fn client_args(port: &str, request: &Request) -> Vec<String> {
    let payload = payload_arg(&request.payload);
    vec![
        "-p".into(),
        port.into(),
        "-f".into(),
        "-l".into(),
        SCRIPT_NAME.into(),
        "--".into(),
        request.cmd.to_string(),
        payload,
        request.wait.as_millis().to_string(),
    ]
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() & 1 == 1 || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Find the relay script's answer in the client's output. The client prints
/// a banner and its own status lines around it, so only a line that starts
/// with one of the markers counts.
pub fn parse_reply(output: &str) -> Result<Reply, AppError> {
    for line in output.lines() {
        let line = line.trim_end();
        if let Some(message) = line.strip_prefix(ERROR_MARKER) {
            return Err(AppError::CommandFailed(format!(
                "The proxmark3 client could not relay the NG frame: {message}"
            )));
        }
        let Some(fields) = line.strip_prefix(REPLY_MARKER) else {
            continue;
        };
        let parts: Vec<&str> = fields.split(' ').collect();
        let &[cmd, status, reason, data] = parts.as_slice() else {
            return Err(malformed(line));
        };
        let data = if data == "-" {
            Some(Vec::new())
        } else {
            decode_hex(data)
        };
        return match (cmd.parse(), status.parse(), reason.parse(), data) {
            (Ok(cmd), Ok(status), Ok(reason), Some(data)) => Ok(Reply {
                cmd,
                status,
                reason,
                data,
            }),
            _ => Err(malformed(line)),
        };
    }
    Err(AppError::CommandFailed(
        "The proxmark3 client gave no NG reply. Is the Proxmark5 in range, switched on and free of other BLE clients?"
            .into(),
    ))
}

fn malformed(line: &str) -> AppError {
    AppError::CommandFailed(format!("Malformed NG reply from the client: {line}"))
}

/// Runs the real `proxmark3`.
struct ProcessRunner;

/// Write the relay script into the dumps directory (the client's working
/// directory for every spawn, session included) unless it is already there,
/// and return that directory. The client's `script run` splits its argument at
/// whitespace, so the script is passed by bare file name and found through the
/// working directory.
pub(crate) fn ensure_script() -> io::Result<std::path::PathBuf> {
    let dir = crate::pm3::connection::get_dumps_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(SCRIPT_NAME);
    if std::fs::read_to_string(&path).ok().as_deref() != Some(SCRIPT) {
        std::fs::write(&path, SCRIPT)?;
    }
    Ok(dir)
}

impl ClientRunner for ProcessRunner {
    fn run(
        &mut self,
        port: &str,
        request: &Request,
        deadline: Duration,
    ) -> Result<String, AppError> {
        let dir = ensure_script().map_err(|e| {
            AppError::CommandFailed(format!("Cannot write the NG relay script: {e}"))
        })?;
        let program = crate::pm3::connection::pm3_binary()
            .unwrap_or_else(|| std::path::PathBuf::from("proxmark3"));
        let mut child = Command::new(&program)
            .args(client_args(port, request))
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                AppError::CommandFailed(format!("Failed to spawn {}: {e}", program.display()))
            })?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::CommandFailed("Client stdout unavailable".into()))?;
        // Read on a thread so a full pipe never blocks the client while the
        // deadline is watched here.
        let reader = std::thread::spawn(move || {
            let mut text = String::new();
            let mut bytes = Vec::new();
            let _ = stdout.read_to_end(&mut bytes);
            text.push_str(&String::from_utf8_lossy(&bytes));
            text
        });
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if started.elapsed() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err(AppError::Timeout(format!(
                        "The proxmark3 client did not answer on {port} within {} s",
                        deadline.as_secs()
                    )));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => {
                    return Err(AppError::CommandFailed(format!(
                        "Waiting for the proxmark3 client failed: {e}"
                    )))
                }
            }
        }
        Ok(reader.join().unwrap_or_default())
    }
}

/// Only one relayed exchange (one client process) at a time in the whole app,
/// whatever the callers do: the BWM serves a single BLE client.
static EXCHANGE_LOCK: Mutex<()> = Mutex::new(());

/// A stream of NG frames that relays every written request frame through the
/// client and serves its reply to the next reads.
pub struct ClientNgStream {
    port: String,
    wait: Duration,
    runner: Box<dyn ClientRunner>,
    pending: Vec<u8>,
    reply: VecDeque<u8>,
}

impl ClientNgStream {
    /// `wait` is how long the client waits for the device's reply.
    pub fn open(port: &str, wait: Duration) -> Result<Self, AppError> {
        Self::with_runner(port, wait, Box::new(ProcessRunner))
    }

    pub fn with_runner(
        port: &str,
        wait: Duration,
        runner: Box<dyn ClientRunner>,
    ) -> Result<Self, AppError> {
        if !transport::is_ble_port(port) {
            return Err(AppError::CommandFailed(format!("Not a BLE port: {port}")));
        }
        Ok(Self {
            port: port.to_string(),
            wait,
            runner,
            pending: Vec::new(),
            reply: VecDeque::new(),
        })
    }

    fn exchange(&mut self, cmd: u16, payload: Vec<u8>) -> Result<(), AppError> {
        let request = Request {
            cmd,
            payload,
            wait: self.wait,
        };
        let _one_exchange = EXCHANGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let output = match session_sender() {
            // The session already holds the link: use it, a second client
            // could not connect.
            Some(session) => session.send(&session_command(&request))?,
            None => {
                transport::require_ble_link_free(&self.port)?;
                self.runner
                    .run(&self.port, &request, CONNECT_ALLOWANCE + self.wait)?
            }
        };
        let reply = parse_reply(&output)?;
        if reply.cmd != cmd {
            return Err(AppError::CommandFailed(format!(
                "The client answered command 0x{:04X} to 0x{cmd:04X}",
                reply.cmd
            )));
        }
        self.reply.extend(build_ng_response(
            reply.cmd,
            reply.status,
            reply.reason,
            &reply.data,
        ));
        Ok(())
    }
}

impl Write for ClientNgStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        // A reply nobody read belongs to an earlier request.
        self.reply.clear();
        while let Some((cmd, payload, used)) =
            parse_ng_request(&self.pending).map_err(io::Error::other)?
        {
            self.pending.drain(..used);
            self.exchange(cmd, payload).map_err(io::Error::other)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for ClientNgStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.reply.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "no reply from the client for this request",
            ));
        }
        let n = out.len().min(self.reply.len());
        for slot in out.iter_mut().take(n) {
            *slot = self.reply.pop_front().unwrap_or_default();
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::ng_protocol::{build_ng_frame, read_ng_response};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Answers every request with the given reply line and records what it saw.
    struct FakeClient {
        seen: Arc<Mutex<Vec<(String, Request)>>>,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        answer: fn(&Request) -> String,
    }

    impl ClientRunner for FakeClient {
        fn run(
            &mut self,
            port: &str,
            request: &Request,
            _deadline: Duration,
        ) -> Result<String, AppError> {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            self.seen
                .lock()
                .expect("seen")
                .push((port.to_string(), request.clone()));
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok((self.answer)(request))
        }
    }

    struct Probe {
        seen: Arc<Mutex<Vec<(String, Request)>>>,
        max_in_flight: Arc<AtomicUsize>,
        in_flight: Arc<AtomicUsize>,
    }

    impl Probe {
        fn new() -> Self {
            Self {
                seen: Arc::new(Mutex::new(Vec::new())),
                max_in_flight: Arc::new(AtomicUsize::new(0)),
                in_flight: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn client(&self, answer: fn(&Request) -> String) -> Box<dyn ClientRunner> {
            Box::new(FakeClient {
                seen: self.seen.clone(),
                in_flight: self.in_flight.clone(),
                max_in_flight: self.max_in_flight.clone(),
                answer,
            })
        }
    }

    fn echo(request: &Request) -> String {
        format!(
            "[=] banner\nPM5NG {} 0 0 {}\n",
            request.cmd,
            if request.payload.is_empty() {
                "-".to_string()
            } else {
                encode_hex(&request.payload)
            }
        )
    }

    const PORT: &str = "ble:Proxmark5";

    /// Tests that relay frames read the process-wide "session holds the link"
    /// flag, and one test sets it, so they must not run side by side.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        transport::BLE_STATE_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn a_written_frame_is_relayed_and_the_reply_decodes_like_a_wire_frame() {
        let _serial = serial();
        let probe = Probe::new();
        let mut stream =
            ClientNgStream::with_runner(PORT, Duration::from_secs(6), probe.client(echo))
                .expect("stream");
        stream
            .write_all(&build_ng_frame(0x0109, &[1, 2, 3]))
            .expect("write");
        let resp = read_ng_response(&mut stream).expect("reply");
        assert_eq!(
            (resp.cmd, resp.status, resp.data),
            (0x0109, 0, vec![1, 2, 3])
        );
        let seen = probe.seen.lock().expect("seen");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, PORT);
        assert_eq!(seen[0].1.cmd, 0x0109);
        assert_eq!(seen[0].1.payload, vec![1, 2, 3]);
    }

    #[test]
    fn a_frame_written_in_pieces_is_relayed_once_when_complete() {
        let _serial = serial();
        let probe = Probe::new();
        let mut stream =
            ClientNgStream::with_runner(PORT, Duration::from_secs(1), probe.client(echo))
                .expect("stream");
        let frame = build_ng_frame(0x0185, &[]);
        stream.write_all(&frame[..5]).expect("first part");
        assert!(probe.seen.lock().expect("seen").is_empty());
        stream.write_all(&frame[5..]).expect("rest");
        assert_eq!(probe.seen.lock().expect("seen").len(), 1);
        assert!(read_ng_response(&mut stream).is_ok());
    }

    #[test]
    fn frames_in_one_write_are_relayed_one_after_the_other() {
        let _serial = serial();
        let probe = Probe::new();
        let mut stream =
            ClientNgStream::with_runner(PORT, Duration::from_secs(1), probe.client(echo))
                .expect("stream");
        let mut both = build_ng_frame(0x0109, &[9]);
        both.extend(build_ng_frame(0x0112, &[]));
        stream.write_all(&both).expect("write");
        let order: Vec<u16> = probe
            .seen
            .lock()
            .expect("seen")
            .iter()
            .map(|(_, r)| r.cmd)
            .collect();
        assert_eq!(order, vec![0x0109, 0x0112]);
        assert_eq!(probe.max_in_flight.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn two_streams_never_run_a_client_at_the_same_time() {
        let _serial = serial();
        // The in-flight counter is shared: if the relay did not serialize,
        // two threads would be inside `run` together and the maximum would be 2.
        let probe = Probe::new();
        let threads: Vec<_> = ["ble:Proxmark5", "ble:6B1E7C2A-0000-4000-8000-000000000001"]
            .into_iter()
            .map(|port| {
                let mut stream =
                    ClientNgStream::with_runner(port, Duration::from_secs(1), probe.client(echo))
                        .expect("stream");
                std::thread::spawn(move || {
                    for _ in 0..3 {
                        stream
                            .write_all(&build_ng_frame(0x0185, &[]))
                            .expect("write");
                        read_ng_response(&mut stream).expect("reply");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("thread");
        }
        assert_eq!(probe.seen.lock().expect("seen").len(), 6);
        assert_eq!(probe.max_in_flight.load(Ordering::SeqCst), 1);
    }

    /// Records what was sent through the session and answers like the client.
    struct FakeSession {
        sent: Mutex<Vec<String>>,
        answer: fn(&str) -> Result<String, AppError>,
    }

    impl SessionSender for FakeSession {
        fn send(&self, line: &str) -> Result<String, AppError> {
            self.sent.lock().expect("sent").push(line.to_string());
            (self.answer)(line)
        }
    }

    fn fake_session(answer: fn(&str) -> Result<String, AppError>) -> Arc<FakeSession> {
        Arc::new(FakeSession {
            sent: Mutex::new(Vec::new()),
            answer,
        })
    }

    #[test]
    fn with_a_session_the_frame_goes_through_it_and_no_client_is_started() {
        let _serial = serial();
        let session = fake_session(|line| {
            assert_eq!(line, "script run phos5gui-ng.lua 265 010203 6000");
            Ok("[+] executing lua\nPM5NG 265 0 0 010203\n".into())
        });
        set_session_sender(Some(session.clone()));
        transport::set_ble_session_active(true);
        let probe = Probe::new();
        let mut stream =
            ClientNgStream::with_runner(PORT, Duration::from_secs(6), probe.client(echo))
                .expect("stream");
        let written = stream.write_all(&build_ng_frame(0x0109, &[1, 2, 3]));
        let resp = written.and_then(|_| read_ng_response(&mut stream).map_err(io::Error::other));
        set_session_sender(None);
        transport::set_ble_session_active(false);
        let resp = resp.expect("reply through the session");
        assert_eq!((resp.cmd, resp.data), (0x0109, vec![1, 2, 3]));
        assert_eq!(session.sent.lock().expect("sent").len(), 1);
        assert!(
            probe.seen.lock().expect("seen").is_empty(),
            "a second client must not be started next to the session"
        );
    }

    #[test]
    fn a_failing_session_reports_the_error_instead_of_starting_a_client() {
        let _serial = serial();
        set_session_sender(Some(fake_session(|_| {
            Err(AppError::CommandFailed("session closed".into()))
        })));
        transport::set_ble_session_active(true);
        let probe = Probe::new();
        let mut stream =
            ClientNgStream::with_runner(PORT, Duration::from_secs(1), probe.client(echo))
                .expect("stream");
        let written = stream.write_all(&build_ng_frame(0x0185, &[]));
        set_session_sender(None);
        transport::set_ble_session_active(false);
        assert!(written
            .expect_err("fails")
            .to_string()
            .contains("session closed"));
        assert!(probe.seen.lock().expect("seen").is_empty());
    }

    #[test]
    fn session_and_one_shot_exchanges_never_overlap() {
        let _serial = serial();
        // Two streams, one through a slow session: the process-wide lock must
        // keep the session from seeing two lines at once.
        struct Slow(AtomicUsize, AtomicUsize);
        impl SessionSender for Slow {
            fn send(&self, _line: &str) -> Result<String, AppError> {
                let now = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                self.1.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                self.0.fetch_sub(1, Ordering::SeqCst);
                Ok("PM5NG 389 0 0 -\n".into())
            }
        }
        let slow = Arc::new(Slow(AtomicUsize::new(0), AtomicUsize::new(0)));
        set_session_sender(Some(slow.clone()));
        transport::set_ble_session_active(true);
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let probe = Probe::new();
                let mut stream =
                    ClientNgStream::with_runner(PORT, Duration::from_secs(1), probe.client(echo))
                        .expect("stream");
                std::thread::spawn(move || {
                    for _ in 0..3 {
                        stream.write_all(&build_ng_frame(389, &[])).expect("write");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("thread");
        }
        set_session_sender(None);
        transport::set_ble_session_active(false);
        assert_eq!(slow.1.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_session_without_a_sender_still_refuses_a_second_client() {
        let _serial = serial();
        // The flag says a session holds the link but nothing can carry the
        // frame: starting a client would fight the session for the link.
        set_session_sender(None);
        transport::set_ble_session_active(true);
        let probe = Probe::new();
        let mut stream =
            ClientNgStream::with_runner(PORT, Duration::from_secs(1), probe.client(echo))
                .expect("stream");
        let written = stream.write_all(&build_ng_frame(0x0185, &[]));
        transport::set_ble_session_active(false);
        assert!(written
            .expect_err("must be refused")
            .to_string()
            .contains("one BLE client at a time"));
        assert!(probe.seen.lock().expect("seen").is_empty());
    }

    #[test]
    fn session_command_carries_script_command_payload_and_wait() {
        let line = session_command(&Request {
            cmd: 0x0184,
            payload: vec![0x0a, 0xff],
            wait: Duration::from_millis(15000),
        });
        assert_eq!(line, "script run phos5gui-ng.lua 388 0aff 15000");
        let empty = session_command(&Request {
            cmd: 1,
            payload: vec![],
            wait: Duration::from_millis(5),
        });
        assert_eq!(empty, "script run phos5gui-ng.lua 1 - 5");
    }

    #[test]
    fn only_ble_ports_are_accepted() {
        let probe = Probe::new();
        for port in ["COM3", "/dev/ttyACM0", "tcp:pm5.local:18888", "ble:"] {
            assert!(
                ClientNgStream::with_runner(port, Duration::from_secs(1), probe.client(echo))
                    .is_err(),
                "{port}"
            );
        }
    }

    #[test]
    fn a_reply_to_another_command_is_rejected() {
        let _serial = serial();
        let probe = Probe::new();
        let mut stream = ClientNgStream::with_runner(
            PORT,
            Duration::from_secs(1),
            probe.client(|_| "PM5NG 1 0 0 -\n".into()),
        )
        .expect("stream");
        let err = stream
            .write_all(&build_ng_frame(0x0185, &[]))
            .expect_err("mismatch");
        assert!(err.to_string().contains("answered command"));
    }

    #[test]
    fn reading_without_a_request_does_not_block() {
        let probe = Probe::new();
        let mut stream =
            ClientNgStream::with_runner(PORT, Duration::from_secs(1), probe.client(echo))
                .expect("stream");
        let mut byte = [0u8; 1];
        let err = stream.read(&mut byte).expect_err("nothing to read");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn client_arguments_pass_port_script_and_hex() {
        let args = client_args(
            "ble:Proxmark5",
            &Request {
                cmd: 0x0184,
                payload: vec![0x0a, 0xff],
                wait: Duration::from_millis(15000),
            },
        );
        assert_eq!(
            args,
            [
                "-p",
                "ble:Proxmark5",
                "-f",
                "-l",
                "phos5gui-ng.lua",
                "--",
                "388",
                "0aff",
                "15000"
            ]
        );
        let empty = client_args(
            "ble:Proxmark5",
            &Request {
                cmd: 1,
                payload: vec![],
                wait: Duration::from_millis(1),
            },
        );
        assert_eq!(empty[7], "-");
    }

    #[test]
    fn reply_parsing_ignores_client_chatter_and_decodes_fields() {
        let out =
            "[+] executing lua phos5gui-ng.lua\n[+] args '388 - 5000'\nPM5NG 388 -1 3 00ff10\r\n";
        assert_eq!(
            parse_reply(out).expect("reply"),
            Reply {
                cmd: 388,
                status: -1,
                reason: 3,
                data: vec![0, 255, 16]
            }
        );
        assert_eq!(
            parse_reply("PM5NG 1 0 0 -").expect("empty").data,
            Vec::<u8>::new()
        );
    }

    #[test]
    fn reply_parsing_reports_failures() {
        let err = parse_reply("PM5NG-ERR No response from the device").expect_err("script error");
        assert!(err.to_string().contains("No response from the device"));
        assert!(parse_reply("[!] could not connect\n")
            .expect_err("no marker")
            .to_string()
            .contains("no NG reply"));
        for bad in [
            "PM5NG 1 0 0",
            "PM5NG x 0 0 -",
            "PM5NG 1 0 0 abc",
            "PM5NG 1 0 0 zz",
            "PM5NG 70000 0 0 -",
            "PM5NG 1 300 0 -",
        ] {
            assert!(parse_reply(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn script_prints_the_markers_the_parser_expects() {
        assert!(SCRIPT.contains(&format!("'{}", REPLY_MARKER.trim_end())));
        assert!(SCRIPT.contains(&format!("'{}", ERROR_MARKER.trim_end())));
        assert!(SCRIPT.contains("core.SendCommandNG"));
        assert!(SCRIPT.contains("core.WaitForResponseTimeout"));
    }
}
