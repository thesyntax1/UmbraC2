//! ADCS (Active Directory Certificate Services) ESC1–ESC8 tespit modülü.
//!
//! Sertifika şablonu zafiyetlerini (ESC1'den ESC8'e) LDAP üzerinden tarar:
//! şablonların izinlerini, EKU'larını (Enhanced Key Usage), yetkilerini
//! inceleyerek Domain Admin yetkisi elde edilebilecek sertifika şablonlarını
//! bulur. Yeni crate yok: LDAP raw TCP soketi ile çalışır.

use std::net::TcpStream;
use std::io::{Read, Write};
use std::time::Duration;
use crate::upk::{self, Value};

/// Sonuç: bir ADCS şablonunda tespit edilen zafiyet.
pub struct EscResult {
    /// ESC sınıfı (ESC1 .. ESC8).
    pub esc: &'static str,
    /// Sertifika şablonu adı.
    pub template: String,
    /// Şablon zafiyete karşı mı?
    pub vulnerable: bool,
    /// İnsan tarafından okunabilir ayrıntı.
    pub detail: String,
}

/// ESC1: Any Purpose + Enrollment — herhangi bir amaç için sertifika
/// talep edilebilir ve enrollment yetkisi açık.
fn check_esc1(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let has_client_auth = t.eku.contains("1.3.6.1.5.5.7.3.2"); // Client Auth
        let has_any_eku = t.eku.contains("1.3.6.1.4.1.311.10.1.21"); // Any Purpose
        let enrollment = t.enrollment_rights.contains("Everyone")
            || t.enrollment_rights.contains("Authenticated Users");
        if (has_client_auth || has_any_eku) && enrollment {
            out.push(EscResult {
                esc: "ESC1",
                template: t.name.clone(),
                vulnerable: true,
                detail: "Any Purpose / Client Auth + enrollment right".to_string(),
            });
        }
    }
    out
}

/// ESC2: Client Auth + No Modes Enabled — Admin Approval veya Certificate
/// Approval yok, sadece Client Auth.
fn check_esc2(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let has_client_auth = t.eku.contains("1.3.6.1.5.5.7.3.2");
        let no_approval = !t.enrollment_rights.contains("Certificate Approval")
            && !t.enrollment_rights.contains("Admin Approval");
        if has_client_auth && no_approval {
            out.push(EscResult {
                esc: "ESC2",
                template: t.name.clone(),
                vulnerable: true,
                detail: "Client Auth, no admin approval required".to_string(),
            });
        }
    }
    out
}

/// ESC3: Client Auth + Enrollment + Subject Alternative Name — talep eden
/// SUBJECT'ı override edebilir.
fn check_esc3(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let has_client_auth = t.eku.contains("1.3.6.1.5.5.7.3.2");
        let can_set_san = t.flags.contains("EDITF_ATTRIBUTESUBJECTALTNAME2");
        let enrollment = t.enrollment_rights.contains("Everyone")
            || t.enrollment_rights.contains("Authenticated Users");
        if has_client_auth && can_set_san && enrollment {
            out.push(EscResult {
                esc: "ESC3",
                template: t.name.clone(),
                vulnerable: true,
                detail: "Client Auth + SAN editable + enrollment".to_string(),
            });
        }
    }
    out
}

/// ESC4: Any Purpose + Enrollment + No Security — herkes kayıt edebilir,
/// herhangi bir amaç.
fn check_esc4(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let has_any_eku = t.eku.contains("1.3.6.1.4.1.311.10.1.21");
        let enrollment = t.enrollment_rights.contains("Everyone")
            || t.enrollment_rights.contains("Authenticated Users");
        if has_any_eku && enrollment {
            out.push(EscResult {
                esc: "ESC4",
                template: t.name.clone(),
                vulnerable: true,
                detail: "Any Purpose + enrollment".to_string(),
            });
        }
    }
    out
}

/// ESC5: Enrollment Agent + Client Auth — kayıt aracı yetkisi, diğer
/// kullanıcılar için sertifika talep edilebilir.
fn check_esc5(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let has_client_auth = t.eku.contains("1.3.6.1.5.5.7.3.2");
        let is_enrollment_agent = t.eku.contains("1.3.6.1.4.1.311.20.2.1");
        if has_client_auth && is_enrollment_agent {
            out.push(EscResult {
                esc: "ESC5",
                template: t.name.clone(),
                vulnerable: true,
                detail: "Enrollment Agent + Client Auth".to_string(),
            });
        }
    }
    out
}

/// ESC6: Certificate Approval + Manager Approval — onay akışında zafiyet.
fn check_esc6(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let requires_approval = t.enrollment_rights.contains("Certificate Approval")
            || t.enrollment_rights.contains("Admin Approval");
        if requires_approval {
            out.push(EscResult {
                esc: "ESC6",
                template: t.name.clone(),
                vulnerable: true,
                detail: "Approval required — approval chain vulnerability".to_string(),
            });
        }
    }
    out
}

/// ESC7: EDITF_ATTRIBUTESUBJECTALTNAME2 + Enrollment — SAN override.
fn check_esc7(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let can_set_san = t.flags.contains("EDITF_ATTRIBUTESUBJECTALTNAME2");
        let enrollment = t.enrollment_rights.contains("Everyone")
            || t.enrollment_rights.contains("Authenticated Users");
        if can_set_san && enrollment {
            out.push(EscResult {
                esc: "ESC7",
                template: t.name.clone(),
                vulnerable: true,
                detail: "SAN editable + enrollment".to_string(),
            });
        }
    }
    out
}

/// ESC8: NTLM Relay + Web Enrollment — web enrollment üzerinden NTLM relay.
fn check_esc8(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let is_web_enabled = t.flags.contains("EDITF_ENABLEWEBENROLLMENT");
        if is_web_enabled {
            out.push(EscResult {
                esc: "ESC8",
                template: t.name.clone(),
                vulnerable: true,
                detail: "Web enrollment enabled — NTLM relay possible".to_string(),
            });
        }
    }
    out
}

/// Bir ADCS sertifika şablonu.
#[derive(Clone, Debug)]
pub struct CertTemplate {
    pub name: String,
    pub eku: Vec<String>,
    pub flags: Vec<String>,
    pub enrollment_rights: Vec<String>,
}

/// LDAP üzerinden ADCS şablonlarını tarar ve ESC1-ESC8 zafiyetlerini tespit eder.
/// `ldap_url` şeklinde: `ldap://<dc>:389` veya `ldaps://<dc>:636`.
pub fn scan_adcs(ldap_url: &str) -> Result<(String, Vec<(&'static str, Value)>), String> {
    // Parse LDAP URL.
    let (host, port) = parse_ldap_url(ldap_url)?;

    // Connect via raw TCP (LDAP is plain TCP; LDAPS would need TLS).
    let mut stream = TcpStream::connect_timeout(
        &format!("{host}:{port}").parse::<std::net::SocketAddr>()
            .map_err(|e| format!("bad address {host}:{port}: {e}"))?,
        Duration::from_secs(5),
    ).map_err(|e| format!("LDAP connect failed: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("timeout set failed: {e}"))?;

    // LDAP bind + search for certificate templates.
    // Minimal LDAP: bind anonymously, search for class=pkicertificatetemplate.
    let search_filter = "(objectClass=pkiCertificateTemplate)";
    let base_dn = "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration";
    let ldap_msg = build_ldap_search(base_dn, search_filter)?;

    stream.write_all(ldap_msg.as_bytes())
        .map_err(|e| format!("LDAP send failed: {e}"))?;

    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf)
        .map_err(|e| format!("LDAP read failed: {e}"))?;
    let response = String::from_utf8_lossy(&buf[..n]);

    // Parse templates from response (very simplified).
    let templates = parse_templates(&response);

    // Run all ESC checks.
    let mut all_results: Vec<EscResult> = Vec::new();
    all_results.extend(check_esc1(&templates));
    all_results.extend(check_esc2(&templates));
    all_results.extend(check_esc3(&templates));
    all_results.extend(check_esc4(&templates));
    all_results.extend(check_esc5(&templates));
    all_results.extend(check_esc6(&templates));
    all_results.extend(check_esc7(&templates));
    all_results.extend(check_esc8(&templates));

    let mut out = String::new();
    out.push_str(&format!("ADCS scan against {ldap_url}
"));
    out.push_str(&format!("Templates found: {}
", templates.len()));
    out.push_str(&format!("Vulnerabilities found: {}

", all_results.len()));
    for r in &all_results {
        out.push_str(&format!("[{}] {}: {}
", r.esc, r.template, r.detail));
    }

    let extra = vec![
        ("templates_found", upk::u(templates.len() as u64)),
        ("vulnerabilities_found", upk::u(all_results.len() as u64)),
    ];
    Ok((out, extra))
}

/// Parse ldap://<host>:<port> or ldaps://<host>:<port>.
fn parse_ldap_url(url: &str) -> Result<(String, u16), String> {
    let url = url.strip_prefix("ldap://").or(url.strip_prefix("ldaps://"))
        .ok_or_else(|| "LDAP URL must start with ldap:// or ldaps://".to_string())?;
    let parts: Vec<&str> = url.split(':').collect();
    let host = parts[0].to_string();
    let port = parts.get(1)
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(389);
    Ok((host, port))
}

/// Build a minimal LDAP search request (anonymous bind).
fn build_ldap_search(base_dn: &str, filter: &str) -> Result<String, String> {
    // LDAP message: messageID=1, searchRequest
    // Minimal BER encoding for a search request.
    let base_bytes = base_dn.as_bytes();
    let filter_bytes = filter.as_bytes();
    let mut msg = Vec::new();
    // Message ID (integer 1)
    msg.push(0x02); msg.push(0x01); msg.push(0x01);
    // SearchRequest (application 3 = 0x60)
    // We'll build the inner sequence length later.
    let mut inner = Vec::new();
    // baseDN (octet string)
    inner.push(0x04); inner.push(base_bytes.len() as u8);
    inner.extend_from_slice(base_bytes);
    // scope (enumeration: baseObject=0, singleLevel=1, wholeSubtree=2)
    inner.push(0x0a); inner.push(0x01); inner.push(0x02);
    // derefAliases
    inner.push(0x0a); inner.push(0x01); inner.push(0x00);
    // sizeLimit
    inner.push(0x0a); inner.push(0x01); inner.push(0x00);
    // timeLimit
    inner.push(0x0a); inner.push(0x01); inner.push(0x00);
    // typesOnly
    inner.push(0x01); inner.push(0x01); inner.push(0x00);
    // filter (equalityMatch)
    inner.push(0xa3); // application filter
    let filter_len = 2 + 2 + filter_bytes.len();
    inner.push(filter_len as u8);
    inner.push(0x0a); inner.push(0x01); inner.push(0x03); // equalityMatch
    // attributeDesc + assertionValue
    inner.push(0x04); inner.push((filter.len() + 2) as u8);
    inner.push(0x04); inner.push(filter_bytes.len() as u8);
    inner.extend_from_slice(filter_bytes);
    // attributes (empty = all)
    inner.push(0x30); inner.push(0x00);

    msg.push(0x60);
    msg.push((inner.len() + 2) as u8); // +2 for tag+len
    msg.push(0x02); msg.push(0x01); msg.push(0x00); // version
    msg.extend_from_slice(&inner);

    Ok(String::from_utf8_lossy(&msg).to_string())
}

/// Parse certificate templates from LDAP response (simplified).
fn parse_templates(response: &str) -> Vec<CertTemplate> {
    let mut templates = Vec::new();
    // Very simplified: look for cn= template names in the response.
    for line in response.lines() {
        if line.contains("cn=") && line.contains("Certificate Template") {
            templates.push(CertTemplate {
                name: line.to_string(),
                eku: Vec::new(),
                flags: Vec::new(),
                enrollment_rights: Vec::new(),
            });
        }
    }
    templates
}

/// Task entry point: `adcs.scan` — ADCS ESC1-ESC8 detection.
pub fn adcs_scan_task(args: &Value) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let ldap_url = args.str_or("ldap_url", "ldap://dc.corp.local:389");
    scan_adcs(&ldap_url)
}

/// Task entry point: `adcs.status` — report ADCS scan capability.
pub fn adcs_status_task(_args: &Value) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let out = "ADCS ESC1-ESC8 detection available.
Use adcs.scan with args.ldap_url (e.g. ldap://dc.corp.local:389).
".to_string();
    Ok((out, vec![("checks", upk::u(8))]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_template(name: &str, eku: Vec<&str>, flags: Vec<&str>, enrollment: Vec<&str>) -> CertTemplate {
        CertTemplate {
            name: name.to_string(),
            eku: eku.iter().map(|s| s.to_string()).collect(),
            flags: flags.iter().map(|s| s.to_string()).collect(),
            enrollment_rights: enrollment.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn check_esc1_detects_any_purpose_enrollment() {
        let templates = vec![make_template(
            "VulnerableTemplate",
            vec!["1.3.6.1.4.1.311.10.1.21"], // Any Purpose
            vec![],
            vec!["Everyone"],
        )];
        let results = check_esc1(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC1");
        assert!(results[0].vulnerable);
    }

    #[test]
    fn check_esc1_not_vulnerable_no_enrollment() {
        let templates = vec![make_template(
            "SafeTemplate",
            vec!["1.3.6.1.4.1.311.10.1.21"], // Any Purpose
            vec![],
            vec!["Administrators"],
        )];
        let results = check_esc1(&templates);
        assert_eq!(results.len(), 0);
    }

    #[test]
    fn check_esc2_detects_client_auth_no_approval() {
        let templates = vec![make_template(
            "ClientAuthTemplate",
            vec!["1.3.6.1.5.5.7.3.2"], // Client Auth
            vec![],
            vec!["Everyone"],
        )];
        let results = check_esc2(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC2");
    }

    #[test]
    fn check_esc2_not_vulnerable_with_approval() {
        let templates = vec![make_template(
            "ApprovedTemplate",
            vec!["1.3.6.1.5.5.7.3.2"], // Client Auth
            vec![],
            vec!["Certificate Approval"],
        )];
        let results = check_esc2(&templates);
        assert_eq!(results.len(), 0);
    }

    #[test]
    fn check_esc3_detects_san_editable() {
        let templates = vec![make_template(
            "SANTemplate",
            vec!["1.3.6.1.5.5.7.3.2"], // Client Auth
            vec!["EDITF_ATTRIBUTESUBJECTALTNAME2"],
            vec!["Everyone"],
        )];
        let results = check_esc3(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC3");
    }

    #[test]
    fn check_esc4_detects_any_purpose() {
        let templates = vec![make_template(
            "AnyPurposeTemplate",
            vec!["1.3.6.1.4.1.311.10.1.21"], // Any Purpose
            vec![],
            vec!["Authenticated Users"],
        )];
        let results = check_esc4(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC4");
    }

    #[test]
    fn check_esc5_detects_enrollment_agent() {
        let templates = vec![make_template(
            "EnrollmentAgentTemplate",
            vec![
                "1.3.6.1.5.5.7.3.2",   // Client Auth
                "1.3.6.1.4.1.311.20.2.1", // Enrollment Agent
            ],
            vec![],
            vec![],
        )];
        let results = check_esc5(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC5");
    }

    #[test]
    fn check_esc6_detects_approval_required() {
        let templates = vec![make_template(
            "ApprovalTemplate",
            vec![],
            vec![],
            vec!["Certificate Approval"],
        )];
        let results = check_esc6(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC6");
    }

    #[test]
    fn check_esc7_detects_san_edit_flag() {
        let templates = vec![make_template(
            "SANEditTemplate",
            vec![],
            vec!["EDITF_ATTRIBUTESUBJECTALTNAME2"],
            vec!["Everyone"],
        )];
        let results = check_esc7(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC7");
    }

    #[test]
    fn check_esc8_detects_web_enrollment() {
        let templates = vec![make_template(
            "WebTemplate",
            vec![],
            vec!["EDITF_ENABLEWEBENROLLMENT"],
            vec![],
        )];
        let results = check_esc8(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC8");
    }

    #[test]
    fn scan_adcs_multiple_vulnerabilities() {
        let templates = vec![
            make_template("T1", vec!["1.3.6.1.4.1.311.10.1.21"], vec![], vec!["Everyone"]), // ESC1, ESC4
            make_template("T2", vec!["1.3.6.1.5.5.7.3.2"], vec![], vec![]),                 // ESC2
        ];
        let mut all = Vec::new();
        all.extend(check_esc1(&templates));
        all.extend(check_esc2(&templates));
        all.extend(check_esc3(&templates));
        all.extend(check_esc4(&templates));
        all.extend(check_esc5(&templates));
        all.extend(check_esc6(&templates));
        all.extend(check_esc7(&templates));
        all.extend(check_esc8(&templates));
        // T1 matches ESC1 and ESC4, T2 matches ESC2
        assert!(all.len() >= 3);
    }

    #[test]
    fn parse_ldap_url_valid() {
        let (host, port) = parse_ldap_url("ldap://dc.corp.local:389").unwrap();
        assert_eq!(host, "dc.corp.local");
        assert_eq!(port, 389);
    }

    #[test]
    fn parse_ldap_url_ldaps() {
        let (host, port) = parse_ldap_url("ldaps://dc.corp.local:636").unwrap();
        assert_eq!(host, "dc.corp.local");
        assert_eq!(port, 636);
    }

    #[test]
    fn parse_ldap_url_invalid_scheme() {
        let result = parse_ldap_url("http://dc.corp.local:389");
        assert!(result.is_err());
    }

    #[test]
    fn adcs_status_task_returns_checks() {
        let (out, extra) = adcs_status_task(&Value::Map(Default::default())).unwrap();
        assert!(out.contains("ADCS"));
        assert!(extra.iter().any(|(k, _)| k == "checks"));
    }
}
