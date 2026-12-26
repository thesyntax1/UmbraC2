//! Host reconnaissance reported in the HELLO metadata.

use crate::upk::{self, Value};

pub fn hostname() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    if let Ok(v) = std::fs::read_to_string("/etc/hostname") {
        let t = v.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    "unknown".to_string()
}

pub fn username() -> String {
    for var in ["USER", "USERNAME", "LOGNAME"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    "unknown".to_string()
}

/// Unix effective uid (used as a crude privilege indicator).
#[cfg(unix)]
pub fn euid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let _real = parts.next()?;
            let effective = parts.next()?;
            return effective.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(not(unix))]
pub fn euid() -> Option<u32> {
    None
}

/// True when the process appears to run with elevated privileges.
pub fn is_elevated() -> bool {
    if let Some(uid) = euid() {
        return uid == 0;
    }
    false
}

pub fn integrity() -> String {
    match euid() {
        Some(0) => "system".to_string(),
        Some(uid) => format!("uid={uid}"),
        None => {
            if is_elevated() {
                "high".to_string()
            } else {
                "medium".to_string()
            }
        }
    }
}

/// HELLO metadata map.
pub fn meta(version: &str) -> Value {
    upk::map(vec![
        ("host", upk::s(&hostname())),
        ("os", upk::s(std::env::consts::OS)),
        ("arch", upk::s(std::env::consts::ARCH)),
        ("user", upk::s(&username())),
        ("pid", upk::i(std::process::id() as i64)),
        ("integ", upk::s(&integrity())),
        ("ver", upk::s(version)),
        ("family", upk::s(std::env::consts::FAMILY)),
    ])
}

/// Human readable report for the `sysinfo` task.
pub fn report() -> String {
    let mut out = String::new();
    out.push_str(&format!("host      : {}\n", hostname()));
    out.push_str(&format!("user      : {}\n", username()));
    out.push_str(&format!("os        : {}\n", std::env::consts::OS));
    out.push_str(&format!("family    : {}\n", std::env::consts::FAMILY));
    out.push_str(&format!("arch      : {}\n", std::env::consts::ARCH));
    out.push_str(&format!("pid       : {}\n", std::process::id()));
    out.push_str(&format!("integrity : {}\n", integrity()));
    out.push_str(&format!(
        "cwd       : {}\n",
        std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "?".into())
    ));
    // The platform detail below sysinfo's common core.  Every line comes
    // from the host itself (never from the environment, which lies), and
    // a line is printed only when the host answered: a missing file is
    // the answer, not a guess.
    #[cfg(target_os = "linux")]
    {
        if let Some(distro) = distro() {
            out.push_str(&format!("distro    : {distro}\n"));
        }
        if let Some(kernel) = kernel_release() {
            out.push_str(&format!("kernel    : {kernel}\n"));
        }
        if let Some(uptime) = uptime_text() {
            out.push_str(&format!("uptime    : {uptime}\n"));
        }
        if let Some(cpu) = cpu_model() {
            out.push_str(&format!("cpu       : {cpu}\n"));
        }
    }
    #[cfg(unix)]
    {
        if let Some(groups) = group_names() {
            out.push_str(&format!("groups    : {}\n", groups.join(", ")));
        }
    }
    // The Windows detail, from the same places the terminal would read
    // them: the CurrentVersion key for the OS, the processor key for
    // the cpu, and the tick count for the uptime.
    #[cfg(windows)]
    {
        if let Some(version) = windows_version() {
            out.push_str(&format!("version   : {version}\n"));
        }
        if let Some(uptime) = windows_uptime_text() {
            out.push_str(&format!("uptime    : {uptime}\n"));
        }
        if let Some(cpu) = windows_cpu() {
            out.push_str(&format!("cpu       : {cpu}\n"));
        }
    }
    out
}

/// The distribution name, from /etc/os-release's PRETTY_NAME line.
///
/// That file is written by the distribution itself and is the one place
/// it names itself; the kernel release (uname) says only "linux".
#[cfg(target_os = "linux")]
pub fn distro() -> Option<String> {
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            let name = rest.trim().trim_matches('"');
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// The kernel release, /proc/sys/kernel/osrelease (the uname answer).
#[cfg(target_os = "linux")]
pub fn kernel_release() -> Option<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let release = text.trim();
    if release.is_empty() {
        None
    } else {
        Some(release.to_string())
    }
}

/// How long the machine has been up, from /proc/uptime's first field.
///
/// Rendered as days, hours and minutes: the seconds fraction is below
/// the precision an operator needs, and uptime moves anyway.
#[cfg(target_os = "linux")]
pub fn uptime_text() -> Option<String> {
    let text = std::fs::read_to_string("/proc/uptime").ok()?;
    let seconds: f64 = text.split_whitespace().next()?.parse().ok()?;
    Some(uptime_from_seconds(seconds as u64))
}

/// Render a number of seconds as days, hours and minutes.
///
/// Shared by the Linux reader (/proc/uptime) and the Windows one
/// (GetTickCount64): both count from boot, both owe the operator the
/// same shape of answer.
#[cfg(any(target_os = "linux", windows))]
fn uptime_from_seconds(total: u64) -> String {
    let (days, hours, minutes) = (total / 86400, (total % 86400) / 3600, (total % 3600) / 60);
    if days > 0 {
        format!("{days}d {hours}h {minutes}m")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}

/// The OS version on Windows: product name, release and build, from
/// the CurrentVersion key the system itself maintains.
#[cfg(windows)]
pub fn windows_version() -> Option<String> {
    let key = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    let mut parts: Vec<String> = Vec::new();
    if let Some(product) = crate::registry::string_value("HKLM", key, "ProductName") {
        parts.push(product);
    }
    if let Some(release) = crate::registry::string_value("HKLM", key, "DisplayVersion") {
        parts.push(release);
    }
    if let Some(build) = crate::registry::string_value("HKLM", key, "CurrentBuildNumber") {
        parts.push(format!("build {build}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" \u{b7} "))
    }
}

/// How long the machine has been up on Windows, from the tick count
/// (milliseconds since boot, in a 64-bit count that does not wrap).
#[cfg(windows)]
pub fn windows_uptime_text() -> Option<String> {
    extern "system" {
        fn GetTickCount64() -> u64;
    }
    let millis = unsafe { GetTickCount64() };
    Some(uptime_from_seconds(millis / 1000))
}

/// The processor name on Windows, as the processor key reports it.
#[cfg(windows)]
pub fn windows_cpu() -> Option<String> {
    crate::registry::string_value(
        "HKLM",
        "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        "ProcessorNameString",
    )
}

/// The processor model, from the first "model name" (or ARM's "Model")
/// line of /proc/cpuinfo.
#[cfg(target_os = "linux")]
pub fn cpu_model() -> Option<String> {
    let text = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    let mut fallback: Option<String> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("model name") {
            let name = rest.trim().trim_start_matches(':').trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
        if fallback.is_none() {
            if let Some(rest) = line.strip_prefix("Model") {
                let name = rest.trim().trim_start_matches(':').trim();
                if !name.is_empty() {
                    fallback = Some(name.to_string());
                }
            }
        }
    }
    fallback
}

/// The names of the groups this process belongs to, from the Groups line
/// of /proc/self/status resolved through /etc/group.
///
/// The kernel's view, not the shell's: a group that was granted but not
/// yet picked up by a running process does not appear, exactly as the
/// process itself experiences it.
#[cfg(unix)]
pub fn group_names() -> Option<Vec<String>> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let mut gids: Vec<u32> = Vec::new();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Groups:") {
            for field in rest.split_whitespace() {
                if let Ok(gid) = field.parse::<u32>() {
                    gids.push(gid);
                }
            }
            break;
        }
    }
    if gids.is_empty() {
        return None;
    }
    let group_file = std::fs::read_to_string("/etc/group").ok()?;
    let mut names: Vec<String> = Vec::new();
    for line in group_file.lines() {
        let mut fields = line.split(':');
        let (name, gid) = match (fields.next(), fields.nth(1)) {
            (Some(n), Some(g)) => (n, g),
            _ => continue,
        };
        if let Ok(gid) = gid.trim().parse::<u32>() {
            if gids.contains(&gid) && !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    if names.is_empty() {
        None
    } else {
        Some(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_of_a_fresh_boot_is_minutes() {
        #[cfg(target_os = "linux")]
        {
            if let Some(text) = uptime_text() {
                // Days, hours or minutes: whatever the host has been up,
                // the answer is never empty and never a fraction.
                assert!(!text.is_empty());
                assert!(!text.contains('.'), "{text}");
            }
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn uptime_renders_days_hours_minutes() {
        assert_eq!(uptime_from_seconds(0), "0m");
        assert_eq!(uptime_from_seconds(59), "0m");
        assert_eq!(uptime_from_seconds(3_661), "1h 1m");
        assert_eq!(uptime_from_seconds(90_061), "1d 1h 1m");
    }

    #[test]
    fn the_kernel_release_never_smells_of_the_environment() {
        #[cfg(target_os = "linux")]
        {
            // Read from /proc: a forged uname variable cannot move it.
            if let Some(release) = kernel_release() {
                assert!(!release.is_empty());
                assert!(!release.contains(' '), "{release}");
            }
        }
    }
}
