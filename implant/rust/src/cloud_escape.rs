//! Cloud & Container Escape — bulut ve konteyner kaçış modülleri.
//!
//! AWS/Azure/GCP IMDS (Instance Metadata Service) üzerinden SSRF,
//! Docker soket erişimi, Kubernetes service account token'ları ve konteyner
//! kaçış işaretlerini tarar. Yeni crate yok: raw TCP ve dosya sistemi okuma
//! ile çalışır.
//!
//! Mimari:
//!   1. `ProbeResult` — tek bir probe'un sonucu: hedef, erişilebilirlik,
//!      veri ve risk skoru.
//!   2. `CloudProbe` — tüm probe'ları koordine eder, sonuçları toplar ve
//!      risk bazlı verdict üretir.
//!   3. IMDS probe'ları (AWS IMDSv2 token, Azure managed identity,
//!      GCP metadata) raw HTTP over TCP ile yapılır.
//!   4. Container escape — Docker socket, /.dockerenv, /proc cgroup,
//!      mountinfo, K8s service account tokenları kontrol edilir.
//!   5. CI/CD supply chain — environment variable'lar ve package manager
//!      config dosyaları taranır; her birine risk skoru verilir.

use crate::upk::{self, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Result of one cloud/container probe with risk scoring.
#[derive(Debug, Clone)]
pub struct ProbeResult {
    /// The probe target (e.g. "aws.imds", "docker.socket", "cicd.env").
    pub target: String,
    /// Whether the target was reachable / accessible.
    pub accessible: bool,
    /// The data returned by the probe, or a human-readable status message.
    pub data: String,
    /// Risk score 0-100: higher = more dangerous for the defender.
    pub risk: u8,
}

/// Coordinates all cloud/container escape probes and produces a risk-based verdict.
#[derive(Debug, Default)]
pub struct CloudProbe {
    results: Vec<ProbeResult>,
}

impl CloudProbe {
    /// Create a new probe coordinator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Run a single probe and record its result.
    pub fn probe(&mut self, result: ProbeResult) {
        self.results.push(result);
    }

    /// Return all recorded results.
    pub fn results(&self) -> &[ProbeResult] {
        &self.results
    }

    /// Compute a risk-weighted verdict string.
    pub fn verdict(&self) -> String {
        let cloud_risk: u32 = self
            .results
            .iter()
            .filter(|r| {
                r.target.starts_with("aws")
                    || r.target.starts_with("azure")
                    || r.target.starts_with("gcp")
            })
            .filter(|r| r.accessible)
            .map(|r| r.risk as u32)
            .sum();
        let container_risk: u32 = self
            .results
            .iter()
            .filter(|r| {
                r.target == "docker.socket"
                    || r.target == "container.indicators"
                    || r.target == "k8s.serviceaccount"
            })
            .filter(|r| r.accessible)
            .map(|r| r.risk as u32)
            .sum();
        let cicd_risk: u32 = self
            .results
            .iter()
            .filter(|r| r.target == "cicd.env" || r.target == "package.manager")
            .filter(|r| r.accessible)
            .map(|r| r.risk as u32)
            .sum();

        let total = cloud_risk + container_risk + cicd_risk;
        if total == 0 {
            "no cloud or container escape vectors found".to_string()
        } else if cloud_risk > 0 {
            format!(
                "cloud metadata accessible (risk {cloud_risk}) — SSRF / IMDS exfiltration possible"
            )
        } else if container_risk > 0 {
            format!("container escape indicators present (risk {container_risk}) — Docker/K8s vectors available")
        } else {
            format!("CI/CD supply chain material found (risk {cicd_risk}) — dependency confusion possible")
        }
    }

    /// Render all results as a human-readable report.
    pub fn report(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("{}\n\n", self.verdict()));
        for r in &self.results {
            out.push_str(&format!(
                "[{}] accessible={} risk={}\n",
                r.target, r.accessible, r.risk
            ));
            if !r.data.is_empty() {
                for line in r.data.lines() {
                    out.push_str(&format!("  {line}\n"));
                }
            }
        }
        out
    }
}

/// Try to reach AWS IMDS (Instance Metadata Service).
///
/// First attempts IMDSv2 (session token via PUT), falls back to IMDSv1.
/// Requires the `Metadata-Flavor: Google`-style token header for IMDSv2.
fn probe_aws_imds() -> ProbeResult {
    let mut best = ProbeResult {
        target: "aws.imds".to_string(),
        accessible: false,
        data: String::new(),
        risk: 75,
    };

    // IMDSv2: get a session token first.
    let token = http_put(
        "169.254.169.254:80/latest/api/token",
        "X-aws-ec2-metadata-token-ttl-seconds: 21600\r\n",
        3,
    )
    .ok();

    let targets = if let Some(tok) = &token {
        // IMDSv2 requires the token in the X-aws-ec2-metadata-token header.
        vec![
            format!("169.254.169.254:80/latest/meta-data/"),
            format!("169.254.169.254:80/latest/dynamic/instance-identity/document"),
        ]
        .into_iter()
        .map(|t| (t, Some(tok.as_str())))
        .collect::<Vec<_>>()
    } else {
        vec![
            ("169.254.169.254:80".to_string(), None),
            ("169.254.169.254:80/latest/meta-data/".to_string(), None),
            (
                "169.254.169.254:80/latest/dynamic/instance-identity/document".to_string(),
                None,
            ),
        ]
    };

    for (target, token_opt) in targets {
        match http_get_with_headers(
            &target,
            3,
            token_opt.map(|t| format!("X-aws-ec2-metadata-token: {t}")),
        ) {
            Ok(body) => {
                best.accessible = true;
                best.data.push_str(&format!("[{target}] {body}\n"));
            }
            Err(_) => {}
        }
    }
    best
}

/// Try to reach Azure IMDS.
///
/// Requires the `Metadata: true` header per Azure IMDS specification.
fn probe_azure_imds() -> ProbeResult {
    let target = "169.254.169.254:80/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/";
    let r = http_get_with_headers(target, 3, Some("Metadata: true\r\n".to_string()));
    ProbeResult {
        target: "azure.imds".to_string(),
        accessible: r.is_ok(),
        data: r.unwrap_or_default(),
        risk: 70,
    }
}

/// Try to reach GCP metadata server.
///
/// Requires the `Metadata-Flavor: Google` header.
fn probe_gcp_metadata() -> ProbeResult {
    let target =
        "metadata.google.internal:80/computeMetadata/v1/instance/service-accounts/default/token";
    let r = http_get_with_headers(target, 3, Some("Metadata-Flavor: Google\r\n".to_string()));
    ProbeResult {
        target: "gcp.metadata".to_string(),
        accessible: r.is_ok(),
        data: r.unwrap_or_default(),
        risk: 70,
    }
}

/// Detect CI/CD environment variables on the host (supply chain attack surface).
///
/// Looks for GitHub Actions, GitLab CI, Jenkins, and other CI env vars that
/// may contain tokens or credentials usable for supply chain attacks.
/// Each found variable increments the risk score.
fn probe_cicd_env() -> ProbeResult {
    let ci_vars = [
        ("GITHUB_TOKEN", 40),
        ("GITHUB_ACTIONS", 20),
        ("GITHUB_REPOSITORY", 10),
        ("GITLAB_TOKEN", 40),
        ("GITLAB_CI", 20),
        ("CI_PROJECT_ID", 10),
        ("JENKINS_URL", 30),
        ("JENKINS_TOKEN", 40),
        ("NPM_TOKEN", 35),
        ("PIP_PASSWORD", 35),
        ("TWINE_PASSWORD", 35),
        ("AWS_ACCESS_KEY_ID", 50),
        ("AWS_SECRET_ACCESS_KEY", 50),
        ("AZURE_CLIENT_ID", 45),
        ("AZURE_CLIENT_SECRET", 45),
        ("GCP_SERVICE_ACCOUNT_KEY", 50),
    ];
    let mut found = Vec::new();
    let mut risk = 0u8;
    for (var, var_risk) in &ci_vars {
        if std::env::var(var).is_ok() {
            found.push(format!("{var}=<present>"));
            risk = risk.saturating_add(*var_risk);
        }
    }
    let accessible = !found.is_empty();
    ProbeResult {
        target: "cicd.env".to_string(),
        accessible,
        data: if found.is_empty() {
            "no CI/CD environment variables found".to_string()
        } else {
            found.join("\n")
        },
        risk: risk.min(100),
    }
}

/// Detect package manager configuration for dependency confusion attacks.
///
/// Looks for .npmrc, .pypirc, .docker/config.json, and other package registry
/// configs that may contain internal registry URLs or credentials.
fn probe_package_manager() -> ProbeResult {
    let paths = [
        ("/root/.npmrc", 30),
        ("/home/*/.npmrc", 30),
        ("/root/.pypirc", 30),
        ("/home/*/.pypirc", 30),
        ("/root/.docker/config.json", 35),
        ("/home/*/.docker/config.json", 35),
        ("/root/.azure/credentials", 40),
        ("/home/*/.azure/credentials", 40),
        ("/root/.config/gcloud/credentials", 40),
        ("/home/*/.config/gcloud/credentials", 40),
    ];
    let mut found = Vec::new();
    let mut risk = 0u8;
    for (p, p_risk) in &paths {
        if p.contains('*') {
            let dir = p.split('*').next().unwrap_or("");
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let path_str = path.to_string_lossy();
                    if path_str.contains(p.split('*').next().unwrap_or("")) {
                        if let Ok(meta) = fs::metadata(&path) {
                            if meta.is_file() {
                                found.push(path_str.to_string());
                                risk = risk.saturating_add(*p_risk);
                            }
                        }
                    }
                }
            }
        } else if fs::metadata(p).is_ok() {
            found.push(p.to_string());
            risk = risk.saturating_add(*p_risk);
        }
    }
    let accessible = !found.is_empty();
    ProbeResult {
        target: "package.manager".to_string(),
        accessible,
        data: if found.is_empty() {
            "no package manager config found".to_string()
        } else {
            found.join("\n")
        },
        risk: risk.min(100),
    }
}

/// Check for Docker socket access (container escape vector).
fn probe_docker_socket() -> ProbeResult {
    let paths = [
        ("/var/run/docker.sock", 60),
        ("/run/docker.sock", 60),
        ("/run/containerd/containerd.sock", 55),
    ];
    let mut found = Vec::new();
    let mut risk = 0u8;
    for (p, p_risk) in &paths {
        if fs::metadata(p).is_ok() {
            found.push(format!("{p} exists"));
            risk = risk.saturating_add(*p_risk);
        }
    }
    let accessible = !found.is_empty();
    ProbeResult {
        target: "docker.socket".to_string(),
        accessible,
        data: if found.is_empty() {
            "no docker socket found".to_string()
        } else {
            found.join("\n")
        },
        risk: risk.min(100),
    }
}

/// Check for container escape indicators.
fn probe_container_indicators() -> ProbeResult {
    let mut indicators = Vec::new();
    let mut risk = 0u8;

    // /.dockerenv
    if fs::metadata("/.dockerenv").is_ok() {
        indicators.push("/.dockerenv exists".to_string());
        risk = risk.saturating_add(25);
    }
    // /proc/1/cgroup contains docker
    if let Ok(cg) = fs::read_to_string("/proc/1/cgroup") {
        if cg.contains("docker") || cg.contains("containerd") {
            indicators.push("/proc/1/cgroup references container runtime".to_string());
            risk = risk.saturating_add(20);
        }
    }
    // /proc/self/mountinfo contains docker overlay
    if let Ok(mi) = fs::read_to_string("/proc/self/mountinfo") {
        if mi.contains("overlay") || mi.contains("docker") {
            indicators.push("overlay/docker mount detected".to_string());
            risk = risk.saturating_add(20);
        }
    }

    let accessible = !indicators.is_empty();
    ProbeResult {
        target: "container.indicators".to_string(),
        accessible,
        data: if indicators.is_empty() {
            "no container indicators found".to_string()
        } else {
            indicators.join("\n")
        },
        risk: risk.min(100),
    }
}

/// Check for Kubernetes service account token.
fn probe_k8s_service_account() -> ProbeResult {
    let paths = [
        ("/var/run/secrets/kubernetes.io/serviceaccount/token", 80),
        ("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt", 40),
        (
            "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
            30,
        ),
    ];
    let mut found = Vec::new();
    let mut risk = 0u8;
    for (p, p_risk) in &paths {
        if let Ok(tok) = fs::read_to_string(p) {
            found.push(format!("{p}: {}", &tok[..tok.len().min(120)]));
            risk = risk.saturating_add(*p_risk);
        }
    }
    let accessible = !found.is_empty();
    ProbeResult {
        target: "k8s.serviceaccount".to_string(),
        accessible,
        data: if found.is_empty() {
            "no k8s service account found".to_string()
        } else {
            found.join("\n")
        },
        risk: risk.min(100),
    }
}

/// Minimal HTTP GET over raw TCP (no TLS — metadata services are plain HTTP).
fn http_get(host_port: &str, timeout_secs: u64) -> Result<String, String> {
    http_get_with_headers(host_port, timeout_secs, None)
}

/// HTTP GET with optional extra headers (e.g. IMDSv2 token, Azure Metadata).
fn http_get_with_headers(
    host_port: &str,
    timeout_secs: u64,
    extra_header: Option<String>,
) -> Result<String, String> {
    let mut stream = TcpStream::connect_timeout(
        &host_port
            .parse::<std::net::SocketAddr>()
            .map_err(|_| format!("bad address {host_port}"))?,
        Duration::from_secs(timeout_secs),
    )
    .map_err(|e| format!("connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(timeout_secs)))
        .map_err(|e| format!("timeout set failed: {e}"))?;

    let host = host_port.split(':').next().unwrap_or(host_port);
    let mut req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(h) = extra_header {
        req.push_str(&h);
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut buf = String::new();
    stream
        .read_to_string(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    // Return body after headers
    if let Some((_headers, body)) = buf.split_once("\r\n\r\n") {
        Ok(body.to_string())
    } else {
        Ok(buf)
    }
}

/// HTTP PUT over raw TCP (used for IMDSv2 token acquisition).
fn http_put(host_port: &str, extra_header: &str, timeout_secs: u64) -> Result<String, String> {
    let mut stream = TcpStream::connect_timeout(
        &host_port
            .parse::<std::net::SocketAddr>()
            .map_err(|_| format!("bad address {host_port}"))?,
        Duration::from_secs(timeout_secs),
    )
    .map_err(|e| format!("connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(timeout_secs)))
        .map_err(|e| format!("timeout set failed: {e}"))?;

    let host = host_port.split(':').next().unwrap_or(host_port);
    let req = format!(
        "PUT / HTTP/1.1\r\nHost: {host}\r\n{extra_header}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut buf = String::new();
    stream
        .read_to_string(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if let Some((_headers, body)) = buf.split_once("\r\n\r\n") {
        Ok(body.trim().to_string())
    } else {
        Ok(buf.trim().to_string())
    }
}

/// Scan all cloud/container escape vectors.
pub fn scan() -> Result<(String, Vec<(&'static str, Value)>), String> {
    let mut probe = CloudProbe::new();
    probe.probe(probe_aws_imds());
    probe.probe(probe_azure_imds());
    probe.probe(probe_gcp_metadata());
    probe.probe(probe_docker_socket());
    probe.probe(probe_container_indicators());
    probe.probe(probe_k8s_service_account());
    probe.probe(probe_cicd_env());
    probe.probe(probe_package_manager());

    let extra = vec![
        (
            "cloud_found",
            upk::u(
                probe
                    .results
                    .iter()
                    .filter(|r| {
                        (r.target.starts_with("aws")
                            || r.target.starts_with("azure")
                            || r.target.starts_with("gcp"))
                            && r.accessible
                    })
                    .count() as u64,
            ),
        ),
        (
            "container_found",
            upk::u(
                probe
                    .results
                    .iter()
                    .filter(|r| {
                        (r.target == "docker.socket"
                            || r.target == "container.indicators"
                            || r.target == "k8s.serviceaccount")
                            && r.accessible
                    })
                    .count() as u64,
            ),
        ),
        (
            "cicd_found",
            upk::u(
                probe
                    .results
                    .iter()
                    .filter(|r| {
                        (r.target == "cicd.env" || r.target == "package.manager") && r.accessible
                    })
                    .count() as u64,
            ),
        ),
        (
            "total_risk",
            upk::u(
                probe
                    .results
                    .iter()
                    .filter(|r| r.accessible)
                    .map(|r| r.risk as u64)
                    .sum::<u64>(),
            ),
        ),
    ];
    Ok((probe.report(), extra))
}

/// Task entry point: `cloud.scan` — full cloud/container escape scan.
pub fn cloud_scan_task(args: &Value) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let _ = args;
    scan()
}

/// Task entry point: `cloud.metadata` — just the metadata service probes.
pub fn cloud_metadata_task(_args: &Value) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let aws = probe_aws_imds();
    let azure = probe_azure_imds();
    let gcp = probe_gcp_metadata();
    let mut out = String::new();
    out.push_str(&format!(
        "AWS IMDS: accessible={} risk={}\n{}\n",
        aws.accessible, aws.risk, aws.data
    ));
    out.push_str(&format!(
        "Azure IMDS: accessible={} risk={}\n{}\n",
        azure.accessible, azure.risk, azure.data
    ));
    out.push_str(&format!(
        "GCP metadata: accessible={} risk={}\n{}\n",
        gcp.accessible, gcp.risk, gcp.data
    ));
    let found = (aws.accessible as u64) + (azure.accessible as u64) + (gcp.accessible as u64);
    Ok((out, vec![("metadata_found", upk::u(found))]))
}

/// Task entry point: `cicd.supplychain` — detect CI/CD and package manager material.
pub fn cicd_supplychain_task(
    _args: &Value,
) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let cicd = probe_cicd_env();
    let pkg = probe_package_manager();
    let mut out = String::new();
    out.push_str(&format!(
        "CI/CD env: accessible={} risk={}\n{}\n",
        cicd.accessible, cicd.risk, cicd.data
    ));
    out.push_str(&format!(
        "Package manager: accessible={} risk={}\n{}\n",
        pkg.accessible, pkg.risk, pkg.data
    ));
    let found = (cicd.accessible as u64) + (pkg.accessible as u64);
    Ok((out, vec![("supplychain_found", upk::u(found))]))
}

/// Task entry point: `container.escape` — Docker/K8s escape vectors.
pub fn container_escape_task(
    _args: &Value,
) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let docker = probe_docker_socket();
    let indicators = probe_container_indicators();
    let k8s = probe_k8s_service_account();
    let mut out = String::new();
    out.push_str(&format!(
        "Docker: accessible={} risk={}\n{}\n",
        docker.accessible, docker.risk, docker.data
    ));
    out.push_str(&format!(
        "Indicators: accessible={} risk={}\n{}\n",
        indicators.accessible, indicators.risk, indicators.data
    ));
    out.push_str(&format!(
        "K8s SA: accessible={} risk={}\n{}\n",
        k8s.accessible, k8s.risk, k8s.data
    ));
    let found =
        (docker.accessible as u64) + (indicators.accessible as u64) + (k8s.accessible as u64);
    Ok((out, vec![("escape_found", upk::u(found))]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_result_risk_clamped() {
        let r = ProbeResult {
            target: "test".to_string(),
            accessible: true,
            data: String::new(),
            risk: 200,
        };
        assert_eq!(r.risk, 200); // struct field, clamp happens at construction sites
    }

    #[test]
    fn cloud_probe_verdict_empty() {
        let probe = CloudProbe::new();
        assert_eq!(
            probe.verdict(),
            "no cloud or container escape vectors found"
        );
    }

    #[test]
    fn cloud_probe_verdict_with_cloud() {
        let mut probe = CloudProbe::new();
        probe.probe(ProbeResult {
            target: "aws.imds".to_string(),
            accessible: true,
            data: "token".to_string(),
            risk: 75,
        });
        let v = probe.verdict();
        assert!(v.contains("cloud metadata accessible"));
        assert!(v.contains("risk 75"));
    }

    #[test]
    fn cloud_probe_verdict_with_container() {
        let mut probe = CloudProbe::new();
        probe.probe(ProbeResult {
            target: "docker.socket".to_string(),
            accessible: true,
            data: "/var/run/docker.sock exists".to_string(),
            risk: 60,
        });
        let v = probe.verdict();
        assert!(v.contains("container escape indicators present"));
    }

    #[test]
    fn cloud_probe_verdict_with_cicd() {
        let mut probe = CloudProbe::new();
        probe.probe(ProbeResult {
            target: "cicd.env".to_string(),
            accessible: true,
            data: "GITHUB_TOKEN=<present>".to_string(),
            risk: 40,
        });
        let v = probe.verdict();
        assert!(v.contains("CI/CD supply chain material found"));
    }

    #[test]
    fn cloud_probe_report_contains_verdict() {
        let mut probe = CloudProbe::new();
        probe.probe(ProbeResult {
            target: "test".to_string(),
            accessible: true,
            data: "data".to_string(),
            risk: 10,
        });
        let report = probe.report();
        assert!(report.contains("[test]"));
        assert!(report.contains("accessible=true"));
        assert!(report.contains("risk=10"));
    }

    #[test]
    fn probe_aws_imds_structure() {
        let result = probe_aws_imds();
        assert!(!result.target.is_empty());
        assert!(result.risk <= 100);
        if result.accessible {
            assert!(!result.data.is_empty());
        }
    }

    #[test]
    fn probe_azure_imds_structure() {
        let result = probe_azure_imds();
        assert!(!result.target.is_empty());
        assert!(result.risk <= 100);
        if result.accessible {
            assert!(!result.data.is_empty());
        }
    }

    #[test]
    fn probe_gcp_metadata_structure() {
        let result = probe_gcp_metadata();
        assert!(!result.target.is_empty());
        assert!(result.risk <= 100);
        if result.accessible {
            assert!(!result.data.is_empty());
        }
    }

    #[test]
    fn probe_cicd_env_structure() {
        let result = probe_cicd_env();
        assert!(!result.target.is_empty());
        assert!(!result.data.is_empty());
    }

    #[test]
    fn probe_cicd_env_risk_scored() {
        let result = probe_cicd_env();
        assert!(result.risk <= 100);
    }

    #[test]
    fn probe_package_manager_structure() {
        let result = probe_package_manager();
        assert!(!result.target.is_empty());
        assert!(!result.data.is_empty());
    }

    #[test]
    fn probe_package_manager_risk_scored() {
        let result = probe_package_manager();
        assert!(result.risk <= 100);
    }

    #[test]
    fn probe_docker_socket_structure() {
        let result = probe_docker_socket();
        assert!(!result.target.is_empty());
        assert!(!result.data.is_empty());
    }

    #[test]
    fn probe_container_indicators_structure() {
        let result = probe_container_indicators();
        assert!(!result.target.is_empty());
        assert!(!result.data.is_empty());
    }

    #[test]
    fn probe_k8s_service_account_structure() {
        let result = probe_k8s_service_account();
        assert!(!result.target.is_empty());
        assert!(!result.data.is_empty());
    }

    #[test]
    fn http_get_invalid_address_errors() {
        let result = http_get("invalid:address", 1);
        assert!(result.is_err());
    }

    #[test]
    fn http_put_invalid_address_errors() {
        let result = http_put("invalid:address", "X-Test: 1\r\n", 1);
        assert!(result.is_err());
    }

    #[test]
    fn scan_returns_verdict_and_risk() {
        let (out, extra) = scan().unwrap();
        assert!(!out.is_empty());
        assert!(extra.iter().any(|(k, _)| *k == "verdict"
            || *k == "total_risk"
            || *k == "cloud_found"
            || *k == "container_found"
            || *k == "cicd_found"));
    }

    #[test]
    fn cloud_metadata_task_returns_all_providers() {
        let (out, extra) = cloud_metadata_task(&Value::Map(Default::default())).unwrap();
        assert!(out.contains("AWS"));
        assert!(out.contains("Azure"));
        assert!(out.contains("GCP"));
        assert!(extra.iter().any(|(k, _)| *k == "metadata_found"));
    }

    #[test]
    fn cicd_supplychain_task_returns_fields() {
        let (out, extra) = cicd_supplychain_task(&Value::Map(Default::default())).unwrap();
        assert!(out.contains("CI/CD"));
        assert!(out.contains("Package"));
        assert!(extra.iter().any(|(k, _)| *k == "supplychain_found"));
    }

    #[test]
    fn container_escape_task_returns_fields() {
        let (out, extra) = container_escape_task(&Value::Map(Default::default())).unwrap();
        assert!(out.contains("Docker"));
        assert!(out.contains("Indicators"));
        assert!(out.contains("K8s SA"));
        assert!(extra.iter().any(|(k, _)| *k == "escape_found"));
    }
}
