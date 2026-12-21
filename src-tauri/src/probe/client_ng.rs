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

    /// Like `send`, but gives up with `Ok(None)` instead of waiting if the
    /// session is busy with another command. For work that may be skipped.
    fn try_send(&self, line: &str) -> Result<Option<String>, AppError> {
        self.send(line).map(Some)
    }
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

/// Arguments of the client process: `--incognito`, the port, flush after every
/// print, the relay script and its parameters. The port is validated by the
/// caller; the other values are numbers and hex.
///
/// `--incognito` goes first, before `-f` (the client reads its options in
/// order, see `connection::one_shot_args`). A relayed exchange is background
/// traffic, the BWM panel polls every few seconds, and without it every one
/// left a new session log file in the client's state directory.
pub fn client_args(port: &str, request: &Request) -> Vec<String> {
    let payload = payload_arg(&request.payload);
    vec![
        "--incognito".into(),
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
    ensure_named_script(SCRIPT_NAME, SCRIPT)
}

/// Write `body` as `name` into the dumps directory unless it is there already,
/// and return that directory.
fn ensure_named_script(name: &str, body: &str) -> io::Result<std::path::PathBuf> {
    let dir = crate::pm3::connection::get_dumps_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(name);
    if std::fs::read_to_string(&path).ok().as_deref() != Some(body) {
        std::fs::write(&path, body)?;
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
        run_client_process(&dir, client_args(port, request), port, deadline)
    }
}

/// Start the client with `args` in `dir`, collect what it prints, and kill it
/// if it has not finished by `deadline`.
fn run_client_process(
    dir: &std::path::Path,
    args: Vec<String>,
    port: &str,
    deadline: Duration,
) -> Result<String, AppError> {
    let program = crate::pm3::connection::pm3_binary()
        .unwrap_or_else(|| std::path::PathBuf::from("proxmark3"));
    let mut child = Command::new(&program)
        .args(args)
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

/// File name of the blink script, written into the dumps directory.
const BLINK_SCRIPT_NAME: &str = "phos5gui-blink.lua";

/// Line a successful blink prints.
const BLINK_OK_MARKER: &str = "PM5BLINK ok";

/// Line prefix of a failed blink, followed by a message.
const BLINK_ERR_MARKER: &str = "PM5BLINK-ERR ";

/// Blink script: the whole card-found blink in one client run, so that over
/// `ble:` it costs one connect or one session command, not one per frame.
/// `args` is `<on_ms> <off_ms> <flashes> <wait_ms>`. Every flash sends green
/// and, whether that worked or not, the release `[0, 0, 0]` that hands the LED
/// back to the firmware; the last frame is always the release.
/// 376 is CMD_PM5_RGB_SET (0x0178); the status is byte 9 of the reply, see
/// `SCRIPT`.
const BLINK_SCRIPT: &str = r#"-- Flashes the PM5 LED green for Phos5GUI over the client's own link.
local on, off, flashes, wait = args:match('^(%d+) (%d+) (%d+) (%d+)$')
if not on then
  print('PM5BLINK-ERR bad arguments')
  return
end
on, off, flashes, wait = tonumber(on), tonumber(off), tonumber(flashes), tonumber(wait)
local RGB_SET = 376
local function set(hex)
  local sent, send_err = core.SendCommandNG(RGB_SET, hex)
  if not sent then return nil, tostring(send_err) end
  local resp, wait_err = core.WaitForResponseTimeout(RGB_SET, wait)
  if not resp then return nil, tostring(wait_err) end
  local status = resp:byte(9)
  if status > 127 then status = status - 256 end
  if status ~= 0 then return nil, 'rejected with status ' .. status end
  return true
end
local failure
for i = 1, flashes do
  local shown, shown_err = set('00ff00')
  if shown then
    core.console('msleep -t ' .. on)
  else
    failure = failure or shown_err
  end
  local released, release_err = set('000000')
  if not released then failure = failure or release_err end
  if failure then break end
  if i < flashes then core.console('msleep -t ' .. off) end
end
if failure then
  print('PM5BLINK-ERR ' .. failure)
else
  print('PM5BLINK ok')
end
"#;

/// Timing of a blink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlinkParams {
    pub flashes: u32,
    pub on: Duration,
    pub off: Duration,
    /// How long the client waits for the device's reply to each frame.
    pub wait: Duration,
}

impl BlinkParams {
    fn script_args(&self) -> String {
        format!(
            "{} {} {} {}",
            self.on.as_millis(),
            self.off.as_millis(),
            self.flashes,
            self.wait.as_millis()
        )
    }

    /// Longest a blink can take once the link is up: every flash waits for
    /// two replies and shows the colour, with the pauses between flashes.
    fn run_time(&self) -> Duration {
        (self.on + self.off + self.wait * 2) * self.flashes
    }
}

/// The client command that runs the blink inside a session.
pub fn blink_session_command(params: &BlinkParams) -> String {
    format!("script run {BLINK_SCRIPT_NAME} {}", params.script_args())
}

/// Arguments of the one-shot client that runs the blink: `--incognito` first,
/// like `client_args`, so the blink leaves no history or log file.
pub fn blink_client_args(port: &str, params: &BlinkParams) -> Vec<String> {
    vec![
        "--incognito".into(),
        "-p".into(),
        transport::client_port(port),
        "-f".into(),
        "-l".into(),
        BLINK_SCRIPT_NAME.into(),
        "--".into(),
        params.on.as_millis().to_string(),
        params.off.as_millis().to_string(),
        params.flashes.to_string(),
        params.wait.as_millis().to_string(),
    ]
}

/// What the blink script printed: `Ok` for its success line, the message of
/// its failure line as an error.
pub fn parse_blink_reply(output: &str) -> Result<(), AppError> {
    for line in output.lines().map(str::trim) {
        if line == BLINK_OK_MARKER {
            return Ok(());
        }
        if let Some(message) = line.strip_prefix(BLINK_ERR_MARKER) {
            return Err(AppError::CommandFailed(format!("Blink failed: {message}")));
        }
    }
    Err(AppError::CommandFailed(
        "The client printed no blink result".into(),
    ))
}

fn busy() -> AppError {
    AppError::CommandFailed("the BLE link is busy, no blink".into())
}

/// Blink over `port` (a `ble:` one). Never waits for the link: if another
/// exchange or a session command is running, it gives up with an error and the
/// caller skips the blink. Through the session that holds the link, the blink
/// is one script run; with no session, one client is started for the whole
/// blink (one connect, not one per frame).
pub fn blink(port: &str, params: &BlinkParams) -> Result<(), AppError> {
    let dir = ensure_named_script(BLINK_SCRIPT_NAME, BLINK_SCRIPT)
        .map_err(|e| AppError::CommandFailed(format!("Cannot write the blink script: {e}")))?;
    blink_with(port, params, session_sender(), |port, params| {
        run_client_process(
            &dir,
            blink_client_args(port, params),
            port,
            CONNECT_ALLOWANCE + params.run_time(),
        )
    })
}

fn blink_with(
    port: &str,
    params: &BlinkParams,
    session: Option<Arc<dyn SessionSender>>,
    one_shot: impl FnOnce(&str, &BlinkParams) -> Result<String, AppError>,
) -> Result<(), AppError> {
    if !transport::is_ble_port(port) {
        return Err(AppError::CommandFailed(format!("Not a BLE port: {port}")));
    }
    let _one_exchange = match EXCHANGE_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return Err(busy()),
    };
    let output = match session {
        // The session holds the link: a second client could not connect.
        Some(session) => session
            .try_send(&blink_session_command(params))?
            .ok_or_else(busy)?,
        None => {
            transport::require_ble_link_free(port)?;
            one_shot(port, params)?
        }
    };
    parse_blink_reply(&output)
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

    fn blink_params() -> BlinkParams {
        BlinkParams {
            flashes: 3,
            on: Duration::from_millis(200),
            off: Duration::from_millis(150),
            wait: Duration::from_millis(2000),
        }
    }

    #[test]
    fn blink_arguments_pass_timing_and_stay_incognito() {
        let args = blink_client_args("ble:Proxmark5", &blink_params());
        assert_eq!(
            args,
            [
                "--incognito",
                "-p",
                "ble:Proxmark5",
                "-f",
                "-l",
                "phos5gui-blink.lua",
                "--",
                "200",
                "150",
                "3",
                "2000"
            ]
        );
        let incognito = args.iter().position(|a| a == "--incognito").unwrap();
        let f = args.iter().position(|a| a == "-f").unwrap();
        assert!(
            incognito < f,
            "with -f first the client still creates a log file"
        );
        assert_eq!(
            blink_session_command(&blink_params()),
            "script run phos5gui-blink.lua 200 150 3 2000"
        );
    }

    #[test]
    fn blink_reply_parsing() {
        assert!(parse_blink_reply("[+] executing lua\nPM5BLINK ok\r\n").is_ok());
        let err = parse_blink_reply("PM5BLINK-ERR rejected with status -1").unwrap_err();
        assert!(err.to_string().contains("rejected with status -1"));
        assert!(parse_blink_reply("nothing useful").is_err());
        assert!(parse_blink_reply("").is_err());
    }

    #[test]
    fn blink_script_always_releases_the_led() {
        assert!(BLINK_SCRIPT.contains(&format!("'{}", BLINK_OK_MARKER.replace(" ok", ""))));
        assert!(BLINK_SCRIPT.contains(BLINK_ERR_MARKER.trim_end()));
        // 0x0178 = 376 is CMD_PM5_RGB_SET.
        assert!(BLINK_SCRIPT.contains("local RGB_SET = 376"));
        // The release is sent in every pass, after the green frame, whether
        // that worked or not: it sits at the loop's own indentation, not
        // inside the `if shown then` branch.
        let released = BLINK_SCRIPT
            .lines()
            .find(|l| l.contains("local released"))
            .unwrap();
        assert!(released.starts_with("  local released"), "{released}");
        let lines: Vec<&str> = BLINK_SCRIPT.lines().collect();
        let shown = lines
            .iter()
            .position(|l| l.contains("local shown"))
            .unwrap();
        let rel = lines
            .iter()
            .position(|l| l.contains("local released"))
            .unwrap();
        assert!(
            lines[shown..rel].contains(&"  end"),
            "the if branch ends before the release"
        );
    }

    #[test]
    fn a_blink_goes_through_the_session_when_it_holds_the_link() {
        let _serial = serial();
        let session = fake_session(|_| Ok("PM5BLINK ok".into()));
        let ran_one_shot = std::cell::Cell::new(false);
        blink_with(
            "ble:Proxmark5",
            &blink_params(),
            Some(session.clone()),
            |_, _| {
                ran_one_shot.set(true);
                Ok(String::new())
            },
        )
        .unwrap();
        assert!(!ran_one_shot.get(), "a second client could not connect");
        assert_eq!(
            session.sent.lock().unwrap().as_slice(),
            ["script run phos5gui-blink.lua 200 150 3 2000"]
        );
    }

    #[test]
    fn a_busy_session_means_no_blink() {
        let _serial = serial();
        struct Busy;
        impl SessionSender for Busy {
            fn send(&self, _line: &str) -> Result<String, AppError> {
                panic!("a blink must not wait for the session");
            }
            fn try_send(&self, _line: &str) -> Result<Option<String>, AppError> {
                Ok(None)
            }
        }
        let err = blink_with(
            "ble:Proxmark5",
            &blink_params(),
            Some(Arc::new(Busy)),
            |_, _| panic!("no client while a session holds the link"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("busy"));
    }

    #[test]
    fn a_blink_waits_for_no_running_exchange() {
        let _serial = serial();
        let running = EXCHANGE_LOCK.lock().unwrap();
        let err = blink_with("ble:Proxmark5", &blink_params(), None, |_, _| {
            panic!("no second client while one is running")
        })
        .unwrap_err();
        drop(running);
        assert!(err.to_string().contains("busy"));
    }

    #[test]
    fn without_a_session_one_client_runs_the_whole_blink() {
        let _serial = serial();
        let calls = std::cell::Cell::new(0);
        blink_with("ble:Proxmark5", &blink_params(), None, |port, params| {
            calls.set(calls.get() + 1);
            assert_eq!(port, "ble:Proxmark5");
            assert_eq!(params.flashes, 3);
            Ok("PM5BLINK ok".into())
        })
        .unwrap();
        assert_eq!(calls.get(), 1);
        // A failure the script reports is returned.
        assert!(blink_with("ble:Proxmark5", &blink_params(), None, |_, _| {
            Ok("PM5BLINK-ERR no NG reply".into())
        })
        .is_err());
    }

    #[test]
    fn only_ble_ports_are_blinked_over_the_client() {
        assert!(blink_with("/dev/ttyACM0", &blink_params(), None, |_, _| Ok(
            String::new()
        ))
        .is_err());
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
                "--incognito",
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
        assert_eq!(empty[8], "-");
        let incognito = empty.iter().position(|a| a == "--incognito").unwrap();
        let f = empty.iter().position(|a| a == "-f").unwrap();
        assert!(
            incognito < f,
            "with -f first the client still creates a log file"
        );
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
