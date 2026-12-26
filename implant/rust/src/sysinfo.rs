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
    let total = seconds as u64;
    let (days, hours, minutes) = (total / 86400, (total % 86400) / 3600, (total % 3600) / 60);
    if days > 0 {
        Some(format!("{days}d {hours}h {minutes}m"))
    } else if hours > 0 {
        Some(format!("{hours}h {minutes}m"))
    } else {
        Some(format!("{minutes}m"))
    }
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
