//! The network configuration of the host.
//!
//! The operator wants to know how the host is reachable: the interfaces it
//! has, the routes it knows, the neighbours it already talked to and the
//! resolvers it uses.  On Linux the answer comes from the kernel's own
//! tables; on Windows from PowerShell's network cmdlets (the same tables,
//! read through the platform's own tools); everywhere else from the
//! platform's tools.

use std::fs;

/// One interface of the host.
pub struct Interface {
    pub name: String,
    pub address: String,
    pub kind: String,
}

/// The network configuration of the host.
pub struct Network {
    pub interfaces: Vec<Interface>,
    pub routes: Vec<String>,
    pub neighbours: Vec<String>,
    pub resolvers: Vec<String>,
    pub source: String,
}

/// Read the network configuration.
pub fn collect() -> Network {
    #[cfg(target_os = "linux")]
    {
        if let Some(net) = from_proc() {
            return net;
        }
    }
    #[cfg(windows)]
    {
        // The tools below are unix ones (/bin/sh, ip, ifconfig): on
        // Windows they cannot even start, and falling through to them
        // would report empty tables as if the host had none.  Windows
        // answers through PowerShell, and if that does not answer the
        // source says so instead of dressing silence up as emptiness.
        match from_windows() {
            Some(net) => return net,
            None => {
                return Network {
                    interfaces: Vec::new(),
                    routes: Vec::new(),
                    neighbours: Vec::new(),
                    resolvers: Vec::new(),
                    source: "windows tools (powershell did not answer)".to_string(),
                }
            }
        }
    }
    from_tools()
}

/// The report of the network configuration, as plain text.
pub fn report() -> String {
    let net = collect();
    let mut out = String::new();
    out.push_str(&format!("source: {}\n", net.source));
    out.push_str("interfaces:\n");
    for iface in &net.interfaces {
        out.push_str(&format!(
            "  {} {} {}\n",
            iface.name, iface.address, iface.kind
        ));
    }
    out.push_str("routes:\n");
    for route in &net.routes {
        out.push_str(&format!("  {route}\n"));
    }
    out.push_str("neighbours:\n");
    for neighbour in &net.neighbours {
        out.push_str(&format!("  {neighbour}\n"));
    }
    out.push_str("resolvers:\n");
    for resolver in &net.resolvers {
        out.push_str(&format!("  {resolver}\n"));
    }
    out
}

/// Read the tables the kernel exports.
#[cfg(target_os = "linux")]
fn from_proc() -> Option<Network> {
    let mut interfaces: Vec<Interface> = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/net/dev") {
        for line in text.lines().skip(2) {
            let mut parts = line.split_whitespace();
            let name = parts.next()?.trim_end_matches(':').to_string();
            let address = parts.next().unwrap_or("").to_string();
            let kind = if fs::metadata(format!("/sys/class/net/{name}")).is_ok() {
                "ethernet".to_string()
            } else {
                "unknown".to_string()
            };
            interfaces.push(Interface {
                name,
                address,
                kind,
            });
        }
    }
    let mut routes: Vec<String> = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/net/route") {
        for line in text.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 8 {
                continue;
            }
            routes.push(format!(
                "destination {} mask {} gateway {}",
                parts[1], parts[7], parts[2]
            ));
        }
    }
    let mut neighbours: Vec<String> = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/net/arp") {
        for line in text.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            neighbours.push(format!("{} {}", parts[3], parts[0]));
        }
    }
    // The IPv6 tables: a host on an IPv6-only network has its routes and
    // its neighbours here, and nowhere else.
    if let Ok(text) = fs::read_to_string("/proc/net/ipv6_route") {
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 10 {
                continue;
            }
            routes.push(format!(
                "ipv6 destination {} prefix {} gateway {}",
                parts[0], parts[1], parts[4]
            ));
        }
    }
    if let Ok(text) = fs::read_to_string("/proc/net/ipv6_neigh") {
        for line in text.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 5 {
                continue;
            }
            neighbours.push(format!("{} {}", parts[4], parts[0]));
        }
    }
    let mut resolvers: Vec<String> = Vec::new();
    if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                resolvers.push(rest.trim().to_string());
            }
        }
    }
    if interfaces.is_empty() && routes.is_empty() && resolvers.is_empty() {
        return None;
    }
    Some(Network {
        interfaces,
        routes,
        neighbours,
        resolvers,
        source: "/proc".to_string(),
    })
}

/// The one PowerShell call that reads the four tables.
///
/// The cmdlets are the platform's own view of the same tables Linux
/// exports under /proc (`Get-NetIPAddress`, `Get-NetRoute`,
/// `Get-NetNeighbor`, `Get-DnsClientServerAddress`), and their property
/// names are not localised, unlike the labels of ipconfig.  One process
/// answers all four, each section behind a marker line, fields joined
/// with `|` (an interface alias never contains one).
#[cfg(windows)]
const WINDOWS_NET_SCRIPT: &str = r#"
'@@IP@@'
Get-NetIPAddress -AddressFamily IPv4,IPv6 -ErrorAction SilentlyContinue | ForEach-Object { '{0}|{1}|{2}' -f $_.InterfaceAlias, $_.IPAddress, $_.AddressFamily }
'@@ROUTE@@'
Get-NetRoute -ErrorAction SilentlyContinue | ForEach-Object { '{0}|{1}|{2}' -f $_.DestinationPrefix, $_.NextHop, $_.InterfaceAlias }
'@@NEIGHBOR@@'
Get-NetNeighbor -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress } | ForEach-Object { '{0}|{1}|{2}' -f $_.IPAddress, $_.LinkLayerAddress, $_.State }
'@@DNS@@'
Get-DnsClientServerAddress -ErrorAction SilentlyContinue | ForEach-Object { '{0}|{1}' -f $_.InterfaceAlias, ($_.ServerAddresses -join ',') }
"#;

/// Read the tables on Windows, through PowerShell.
#[cfg(windows)]
fn from_windows() -> Option<Network> {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            WINDOWS_NET_SCRIPT,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if !text.contains("@@IP@@") {
        return None;
    }
    Some(parse_windows_listing(&text))
}

/// Turn the PowerShell listing into the tables.
///
/// The pure half of `from_windows`, so the shape of the answer is pinned
/// by a test on every platform, not only where PowerShell runs.
#[cfg(any(windows, test))]
fn parse_windows_listing(text: &str) -> Network {
    let mut net = Network {
        interfaces: Vec::new(),
        routes: Vec::new(),
        neighbours: Vec::new(),
        resolvers: Vec::new(),
        source: "windows (powershell)".to_string(),
    };
    let mut section = "";
    for raw in text.lines() {
        let line = raw.trim();
        match line {
            "@@IP@@" => section = "ip",
            "@@ROUTE@@" => section = "route",
            "@@NEIGHBOR@@" => section = "neighbor",
            "@@DNS@@" => section = "dns",
            _ => {}
        }
        if line.is_empty() || line.starts_with("@@") {
            continue;
        }
        match section {
            "ip" => {
                let f: Vec<&str> = line.splitn(3, '|').collect();
                if f.len() == 3 && !f[1].is_empty() && net.interfaces.len() < 64 {
                    net.interfaces.push(Interface {
                        name: f[0].to_string(),
                        address: f[1].to_string(),
                        kind: f[2].to_lowercase(),
                    });
                }
            }
            "route" => {
                let f: Vec<&str> = line.splitn(3, '|').collect();
                if f.len() == 3 && !f[0].is_empty() && net.routes.len() < 200 {
                    net.routes.push(format!(
                        "destination {} via {} dev {}",
                        f[0], f[1], f[2]
                    ));
                }
            }
            "neighbor" => {
                let f: Vec<&str> = line.splitn(3, '|').collect();
                if f.len() == 3 && !f[0].is_empty() && net.neighbours.len() < 200 {
                    // The neighbour as the report prints it everywhere:
                    // its link-layer address, then its address.
                    net.neighbours.push(format!("{} {}", f[1], f[0]));
                }
            }
            "dns" => {
                let mut f = line.splitn(2, '|');
                let _alias = f.next();
                if let Some(addrs) = f.next() {
                    for addr in addrs.split(',') {
                        let addr = addr.trim();
                        if !addr.is_empty() && net.resolvers.len() < 64 {
                            net.resolvers.push(addr.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    net
}

/// Ask the platform's own tools.
fn from_tools() -> Network {
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut routes: Vec<String> = Vec::new();
    let mut neighbours: Vec<String> = Vec::new();
    let mut resolvers: Vec<String> = Vec::new();

    for (command, sink) in [
        ("ip -o addr", 0usize),
        ("ifconfig -a", 1),
        ("ip route", 2),
        ("netstat -rn", 3),
        ("arp -a", 4),
        ("cat /etc/resolv.conf", 5),
    ] {
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(command)
            .output();
        let text = match output {
            Ok(out) => String::from_utf8_lossy(&out.stdout).to_string(),
            Err(_) => continue,
        };
        for line in text.lines() {
            let line = line.trim().to_string();
            if line.is_empty() {
                continue;
            }
            match sink {
                0 | 1 => {
                    if line.starts_with("inet ") {
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if parts.len() > 1 {
                            interfaces.push(Interface {
                                name: String::new(),
                                address: parts[1].to_string(),
                                kind: String::new(),
                            });
                        }
                    }
                }
                2 | 3 => routes.push(line),
                4 => neighbours.push(line),
                _ => {
                    if line.starts_with("nameserver") {
                        resolvers.push(line.replace("nameserver", "").trim().to_string());
                    }
                }
            }
        }
    }
    Network {
        interfaces,
        routes,
        neighbours,
        resolvers,
        source: "tools".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "@@IP@@\nEthernet|192.168.1.5|IPv4\nEthernet|fe80::1ff:fe00:1|IPv6\n@@ROUTE@@\n0.0.0.0/0|192.168.1.1|Ethernet\n192.168.1.0/24|0.0.0.0|Ethernet\n@@NEIGHBOR@@\n192.168.1.1|AA-BB-CC-DD-EE-FF|Reachable\n@@DNS@@\nEthernet|192.168.1.1,8.8.8.8\n";

    #[test]
    fn the_windows_listing_reads_all_four_tables() {
        let net = parse_windows_listing(LISTING);
        assert_eq!(net.interfaces.len(), 2);
        assert_eq!(net.interfaces[0].name, "Ethernet");
        assert_eq!(net.interfaces[0].address, "192.168.1.5");
        assert_eq!(net.interfaces[0].kind, "ipv4");
        assert_eq!(net.interfaces[1].kind, "ipv6");
        assert_eq!(net.routes.len(), 2);
        assert!(net.routes[0].contains("0.0.0.0/0 via 192.168.1.1"));
        assert_eq!(net.neighbours, vec!["AA-BB-CC-DD-EE-FF 192.168.1.1"]);
        assert_eq!(net.resolvers, vec!["192.168.1.1", "8.8.8.8"]);
        assert_eq!(net.source, "windows (powershell)");
    }

    #[test]
    fn an_empty_listing_is_empty_tables() {
        // Silence in, silence out: the parser never invents a row.
        let net = parse_windows_listing("");
        assert!(net.interfaces.is_empty());
        assert!(net.routes.is_empty());
        assert!(net.neighbours.is_empty());
        assert!(net.resolvers.is_empty());
    }
}
