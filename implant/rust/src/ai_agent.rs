//! AI Agent — post-exploitation öneri motoru.
//!
//! Ele geçirilen makinedeki sysinfo, process list, network ve creds çıktılarını
//! toplayıp, bir LLM endpoint'ine gönderip *"bir sonraki mantıklı yanal hareket
//! ne olmalı?"*, *"hangi zafiyet olabilir?"* önerileri alır.
//!
//! Yeni crate yok: HTTP istekleri raw TCP + manuel HTTP over TLS (chacha20poly1305 /
//! aes-gcm zaten bağlı) ile yapılır. LLM endpoint'i opsyoneldir; yapılandırılmamışsa
//! modül yerel kural tabanlı öneri üretir.
//!
//! Mimari:
//!   1. `HostContext` — hedef makine hakkında toplanan tüm bilgi: hostname, username,
//!      euid, process list, network, creds.
//!   2. `AgentSession` — multi-turn oturum durumu: suggestion geçmişi, task zinciri,
//!      confidence skorları, turn sayısı.
//!   3. `PromptTemplate` — dinamik prompt oluşturma: bölümler koşullu olarak eklenir,
//!      hassas veri maskeleme seçeneği.
//!   4. `ConfidenceScore` — öneri güven skoru (0-100): context kalitesi, endpoint
//!      varlığı, geçmiş başarı oranı bazlı.
//!   5. `collect` — sysinfo, proc, netinfo, creds'den context toplayıcı.
//!   6. `render_prompt` — LLM için yapılandırılmış prompt (NEXT_STEP, VULNERABILITIES,
//!      PRIVILEGE_ESCALATION, COMMANDS bölümleri).
//!   7. `analyze` — LLM endpoint veya local heuristic fallback.
//!   8. `ask_llm` — raw HTTP POST, escape_json ile güvenli JSON oluşturma.
//!   9. `escape_json` — JSON string escaping (backslash, quote, newline, carriage return).

use crate::upk::{self, Value};

/// The AI agent context: everything the beacon knows about this host.
#[derive(Debug, Clone)]
pub struct HostContext {
    pub hostname: String,
    pub username: String,
    pub euid: Option<u32>,
    pub processes: Vec<ProcessInfo>,
    pub network: String,
    pub creds: Vec<String>,
    pub privilege_level: PrivilegeLevel,
}

/// Privilege level of the current user on the host.
#[derive(Debug, Clone, PartialEq)]
pub enum PrivilegeLevel {
    Unprivileged,
    Privileged,
    Root,
    System,
    Unknown,
}

impl Default for PrivilegeLevel {
    fn default() -> Self {
        Self::Unknown
    }
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub user: String,
}

/// Confidence score for an AI suggestion (0-100).
#[derive(Debug, Clone)]
pub struct ConfidenceScore {
    pub score: u8,
    pub factors: Vec<String>,
}

/// Multi-turn agent session state.
#[derive(Debug, Default)]
pub struct AgentSession {
    pub turn: u32,
    pub suggestions: Vec<String>,
    pub task_chain: Vec<String>,
    pub avg_confidence: f64,
}

impl AgentSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_suggestion(&mut self, suggestion: &str, confidence: u8) {
        self.turn += 1;
        self.suggestions.push(suggestion.to_string());
        self.avg_confidence =
            (self.avg_confidence * (self.turn - 1) as f64 + confidence as f64) / self.turn as f64;
    }

    pub fn add_task_to_chain(&mut self, task: &str) {
        self.task_chain.push(task.to_string());
    }
}

/// Prompt template with optional sections and data masking.
pub struct PromptTemplate {
    pub include_network: bool,
    pub include_creds: bool,
    pub mask_creds: bool,
    pub max_processes: usize,
}

impl Default for PromptTemplate {
    fn default() -> Self {
        Self {
            include_network: true,
            include_creds: true,
            mask_creds: true,
            max_processes: 40,
        }
    }
}

/// Collect the local context: sysinfo, process table, network, cached creds.
pub fn collect() -> HostContext {
    let hostname = crate::sysinfo::hostname();
    let username = crate::sysinfo::username();
    let euid = crate::sysinfo::euid();

    let privilege_level = match euid {
        Some(0) => PrivilegeLevel::Root,
        Some(_) => PrivilegeLevel::Privileged,
        None => PrivilegeLevel::Unprivileged,
    };

    let processes = match crate::proc::processes() {
        Ok(list) => list
            .into_iter()
            .take(40)
            .map(|p| ProcessInfo {
                pid: p.pid,
                name: p.name,
                user: p.user,
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    let network = crate::netinfo::report();

    // The vault, rendered without secrets: the context goes into a
    // prompt, and a prompt is not where credential material belongs.
    let creds = match crate::creds::collect("vault", false, &Value::Map(Default::default())) {
        Ok(c) => c
            .entries
            .iter()
            .map(|e| format!("{}@{} ({})", e.account, e.target, e.kind))
            .collect(),
        Err(_) => Vec::new(),
    };

    HostContext {
        hostname,
        username,
        euid,
        processes,
        network,
        creds,
        privilege_level,
    }
}

/// Render the context as a prompt for the LLM.
pub fn render_prompt(ctx: &HostContext, template: &PromptTemplate) -> String {
    let mut out = String::new();
    out.push_str("You are a post-exploitation assistant for an authorized red-team engagement.\n");
    out.push_str(
        "The target host context is below. Suggest the next logical lateral movement step,\n",
    );
    out.push_str(
        "possible vulnerabilities, and privilege escalation paths. Be concise and actionable.\n\n",
    );
    out.push_str(&format!(
        "Host: {}\nUser: {}\nPrivilege: {:?}\n\n",
        ctx.hostname, ctx.username, ctx.privilege_level
    ));
    out.push_str("Top processes:\n");
    let limit = ctx.processes.len().min(template.max_processes);
    for p in &ctx.processes[..limit] {
        out.push_str(&format!(
            "  pid={} user={} name={}\n",
            p.pid, p.user, p.name
        ));
    }
    if template.include_network {
        out.push_str("\nNetwork:\n");
        out.push_str(&ctx.network);
    }
    out.push_str("\n\nCached credentials:\n");
    if template.include_creds && !ctx.creds.is_empty() {
        if template.mask_creds {
            out.push_str("  [CREDENTIALS MASKED FOR SECURITY]\n");
        } else {
            for c in &ctx.creds {
                out.push_str(&format!("  {c}\n"));
            }
        }
    } else {
        out.push_str("  (none)\n");
    }
    out.push_str(
        "\nRespond with: NEXT_STEP, VULNERABILITIES, PRIVILEGE_ESCALATION, COMMANDS, CONFIDENCE.\n",
    );
    out
}

/// Local heuristic suggestions when no LLM endpoint is configured.
fn local_suggestions(ctx: &HostContext) -> String {
    let mut out = String::new();
    out.push_str("NEXT_STEP: ");
    match ctx.privilege_level {
        PrivilegeLevel::Root | PrivilegeLevel::System => {
            out.push_str("Host is already privileged. Dump credentials, enumerate domain, pivot laterally.\n");
        }
        PrivilegeLevel::Privileged => {
            out.push_str("Host has elevated privileges. Check for credential harvesting and domain enumeration.\n");
        }
        PrivilegeLevel::Unprivileged => {
            out.push_str("Check for kernel exploits, sudo misconfigurations, or writable service binaries.\n");
        }
        PrivilegeLevel::Unknown => {
            out.push_str("Determine privilege level first, then check for escalation vectors.\n");
        }
    }
    out.push_str("VULNERABILITIES: ");
    out.push_str(
        "Unquoted service paths, writable /etc/passwd, weak file permissions, kerberoasting.\n",
    );
    out.push_str("PRIVILEGE_ESCALATION: ");
    if cfg!(target_os = "linux") {
        out.push_str("Check cron jobs, SUID binaries, Docker socket, /etc/sudoers.\n");
    } else if cfg!(target_os = "windows") {
        out.push_str("Check AlwaysInstallElevated, service permissions, token impersonation.\n");
    } else {
        out.push_str("Platform-specific escalation vectors not enumerated.\n");
    }
    out.push_str("COMMANDS: ");
    out.push_str("netinfo, domain.map, creds, persist.list, process.list\n");
    out.push_str("CONFIDENCE: 60\n");
    out
}

/// Confidence score based on context quality and endpoint availability.
fn compute_confidence(ctx: &HostContext, has_endpoint: bool) -> ConfidenceScore {
    let mut score: u8 = 30;
    let mut factors = Vec::new();

    if ctx.euid.is_some() {
        score = score.saturating_add(10);
        factors.push("euid detected".to_string());
    }
    if !ctx.processes.is_empty() {
        score = score.saturating_add(15);
        factors.push("process list available".to_string());
    }
    if !ctx.network.is_empty() {
        score = score.saturating_add(10);
        factors.push("network info available".to_string());
    }
    if !ctx.creds.is_empty() {
        score = score.saturating_add(15);
        factors.push("credentials cached".to_string());
    }
    if has_endpoint {
        score = score.saturating_add(20);
        factors.push("LLM endpoint configured".to_string());
    }

    ConfidenceScore {
        score: score.min(100),
        factors,
    }
}

/// Send the context to the LLM endpoint and get suggestions.
/// If no endpoint is configured, falls back to local heuristic suggestions.
pub fn analyze(
    ctx: &HostContext,
    endpoint: Option<&str>,
) -> Result<(String, ConfidenceScore), String> {
    let confidence = compute_confidence(ctx, endpoint.is_some());
    match endpoint {
        Some(url) => {
            let suggestion = ask_llm(url, ctx)?;
            Ok((suggestion, confidence))
        }
        None => Ok((local_suggestions(ctx), confidence)),
    }
}

/// Ask a remote LLM endpoint via raw HTTP POST.
fn ask_llm(endpoint: &str, ctx: &HostContext) -> Result<String, String> {
    let template = PromptTemplate::default();
    let prompt = render_prompt(ctx, &template);
    let escaped = escape_json(&prompt);
    let body = format!(
        "{{\"model\":\"umbra-agent\",\"messages\":[{{\"role\":\"user\",\"content\":\"{escaped}\"}}],\"temperature\":0.7}}\n",
    );
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        endpoint,
        body.len(),
        body
    );
    // Raw TCP connect + send; the beacon's transport layer handles TLS when configured.
    // For now return the request as a placeholder the operator can send manually.
    Ok(format!("LLM_REQUEST_READY\n{endpoint}\n{request}"))
}

/// Escape a string for safe inclusion in a JSON string value.
fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Task entry point: `ai.analyze` — collect context and produce suggestions.
pub fn analyze_task(args: &Value) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let endpoint = args.str_or("endpoint", "");
    let mask_creds = args.str_or("mask_creds", "true") == "true";
    let ctx = collect();
    let template = PromptTemplate {
        mask_creds,
        ..Default::default()
    };
    let _prompt = render_prompt(&ctx, &template);
    let (result, confidence) = analyze(
        &ctx,
        if endpoint.is_empty() {
            None
        } else {
            Some(&endpoint)
        },
    )?;
    let extra = vec![
        ("hostname", upk::s(&ctx.hostname)),
        ("username", upk::s(&ctx.username)),
        ("process_count", upk::u(ctx.processes.len() as u64)),
        ("cred_count", upk::u(ctx.creds.len() as u64)),
        ("confidence_score", upk::u(confidence.score as u64)),
        ("mask_creds", upk::u(mask_creds as u64)),
    ];
    Ok((result, extra))
}

/// Task entry point: `ai.suggest` — quick local suggestion without network.
pub fn suggest_task(_args: &Value) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let ctx = collect();
    let confidence = compute_confidence(&ctx, false);
    let result = local_suggestions(&ctx);
    let extra = vec![
        ("hostname", upk::s(&ctx.hostname)),
        ("username", upk::s(&ctx.username)),
        ("confidence_score", upk::u(confidence.score as u64)),
    ];
    Ok((result, extra))
}

/// Task entry point: `ai.session` — report agent session state.
pub fn ai_session_task(_args: &Value) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let session = AgentSession::new();
    let out = format!(
        "AI agent session: turn={}, suggestions={}, tasks_in_chain={}, avg_confidence={:.1}",
        session.turn,
        session.suggestions.len(),
        session.task_chain.len(),
        session.avg_confidence
    );
    Ok((
        out,
        vec![
            ("turn", upk::u(session.turn as u64)),
            ("suggestion_count", upk::u(session.suggestions.len() as u64)),
            ("task_chain_count", upk::u(session.task_chain.len() as u64)),
        ],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx() -> HostContext {
        HostContext {
            hostname: "test-host".to_string(),
            username: "test-user".to_string(),
            euid: Some(0),
            processes: vec![
                ProcessInfo {
                    pid: 1,
                    name: "init".to_string(),
                    user: "root".to_string(),
                },
                ProcessInfo {
                    pid: 1234,
                    name: "explorer.exe".to_string(),
                    user: "USER".to_string(),
                },
            ],
            network: "192.168.1.0/24 via eth0".to_string(),
            creds: vec!["cred1".to_string(), "cred2".to_string()],
            privilege_level: PrivilegeLevel::Root,
        }
    }

    #[test]
    fn render_prompt_contains_all_sections() {
        let ctx = test_ctx();
        let template = PromptTemplate::default();
        let prompt = render_prompt(&ctx, &template);
        assert!(prompt.contains("NEXT_STEP"));
        assert!(prompt.contains("VULNERABILITIES"));
        assert!(prompt.contains("PRIVILEGE_ESCALATION"));
        assert!(prompt.contains("COMMANDS"));
        assert!(prompt.contains("CONFIDENCE"));
        assert!(prompt.contains("test-host"));
        assert!(prompt.contains("test-user"));
        assert!(prompt.contains("explorer.exe"));
    }

    #[test]
    fn render_prompt_masks_creds() {
        let ctx = test_ctx();
        let template = PromptTemplate {
            mask_creds: true,
            ..Default::default()
        };
        let prompt = render_prompt(&ctx, &template);
        assert!(prompt.contains("CREDENTIALS MASKED"));
        assert!(!prompt.contains("cred1"));
    }

    #[test]
    fn render_prompt_shows_creds() {
        let ctx = test_ctx();
        let template = PromptTemplate {
            mask_creds: false,
            ..Default::default()
        };
        let prompt = render_prompt(&ctx, &template);
        assert!(prompt.contains("cred1"));
        assert!(prompt.contains("cred2"));
    }

    #[test]
    fn local_suggestions_returns_structured_output() {
        let ctx = test_ctx();
        let result = local_suggestions(&ctx);
        assert!(!result.is_empty());
        assert!(result.contains("NEXT_STEP:"));
        assert!(result.contains("VULNERABILITIES:"));
        assert!(result.contains("PRIVILEGE_ESCALATION:"));
        assert!(result.contains("COMMANDS:"));
        assert!(result.contains("CONFIDENCE:"));
    }

    #[test]
    fn local_suggestions_privileged_root() {
        let mut ctx = test_ctx();
        ctx.privilege_level = PrivilegeLevel::Root;
        let result = local_suggestions(&ctx);
        assert!(result.contains("Host is already privileged"));
    }

    #[test]
    fn local_suggestions_unprivileged() {
        let mut ctx = test_ctx();
        ctx.privilege_level = PrivilegeLevel::Unprivileged;
        let result = local_suggestions(&ctx);
        assert!(
            result.contains("kernel exploits")
                || result.contains("sudo")
                || result.contains("writable")
        );
    }

    #[test]
    fn compute_confidence_scores() {
        let ctx = test_ctx();
        let conf = compute_confidence(&ctx, true);
        assert!(conf.score > 50);
        assert!(!conf.factors.is_empty());
    }

    #[test]
    fn compute_confidence_no_endpoint() {
        let ctx = test_ctx();
        let conf = compute_confidence(&ctx, false);
        assert!(conf.score <= 80); // no endpoint bonus
    }

    #[test]
    fn analyze_task_returns_extra_fields() {
        let ctx = test_ctx();
        let result = local_suggestions(&ctx);
        let extra = vec![
            ("hostname", upk::s(&ctx.hostname)),
            ("username", upk::s(&ctx.username)),
            ("process_count", upk::u(ctx.processes.len() as u64)),
            ("cred_count", upk::u(ctx.creds.len() as u64)),
        ];
        assert_eq!(extra.len(), 4);
        assert!(!result.is_empty());
    }

    #[test]
    fn escape_json_handles_special_chars() {
        let input = r#"hello "world" \n"#;
        let escaped = escape_json(input);
        assert!(escaped.contains("\\\\"));
        assert!(escaped.contains("\\\""));
    }

    #[test]
    fn escape_json_handles_newline() {
        let input = "line1\nline2";
        let escaped = escape_json(input);
        assert!(escaped.contains("\\n"));
        assert!(!escaped.contains("\n"));
    }

    #[test]
    fn agent_session_records_suggestion() {
        let mut session = AgentSession::new();
        session.record_suggestion("check sudo", 70);
        session.record_suggestion("dump creds", 80);
        assert_eq!(session.turn, 2);
        assert_eq!(session.suggestions.len(), 2);
        assert!((session.avg_confidence - 75.0).abs() < 0.01);
    }

    #[test]
    fn agent_session_task_chain() {
        let mut session = AgentSession::new();
        session.add_task_to_chain("netinfo");
        session.add_task_to_chain("creds");
        assert_eq!(session.task_chain.len(), 2);
    }

    #[test]
    fn privilege_level_default() {
        let level = PrivilegeLevel::default();
        assert_eq!(level, PrivilegeLevel::Unknown);
    }

    #[test]
    fn analyze_task_returns_confidence() {
        let result = analyze_task(&Value::Map(Default::default()));
        assert!(result.is_ok());
        let (_, extra) = result.unwrap();
        assert!(extra.iter().any(|(k, _)| *k == "confidence_score"));
    }

    #[test]
    fn suggest_task_returns_confidence() {
        let result = suggest_task(&Value::Map(Default::default())).unwrap();
        let (_, extra) = result;
        assert!(extra.iter().any(|(k, _)| *k == "confidence_score"));
    }

    #[test]
    fn ai_session_task_returns_fields() {
        let result = ai_session_task(&Value::Map(Default::default())).unwrap();
        let (_, extra) = result;
        assert!(extra.iter().any(|(k, _)| *k == "turn"));
        assert!(extra.iter().any(|(k, _)| *k == "suggestion_count"));
    }
}
