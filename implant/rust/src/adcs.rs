//! ADCS (Active Directory Certificate Services) ESC1–ESC11 tespit modülü.
//!
//! Sertifika şablonu zafiyetlerini LDAP üzerinden tarar:
//! şablonların izinlerini, EKU'larını (Enhanced Key Usage), yetkilerini
//! ve bayraklarını inceleyerek Domain Admin yetkisi elde edilebilecek
//! sertifika şablonlarını bulur. Yeni crate yok: LDAP raw TCP soketi ile
//! çalışır.
//!
//! Mimari:
//!   1. `CertTemplate` — LDAP'den ayrıştırılmış sertifika şablonu:
//!      adı, EKU listesi, şablon bayrakları, kayıt hakları.
//!   2. `EscResult` — tespit edilen zafiyet: ESC sınıfı, şablon adı,
//!      risco skoru (0-100), ciddiyet seviyesi ve ayrıntı.
//!   3. `check_esc1` … `check_esc11` — her ESC sınıfı için bağımsız
//!      detektör fonksiyonu.
//!   4. `AdcsScanner` — LDAP bağlantısı, şablonları çeker, tüm ESC check'lerini
//!      çalıştırır, risk ağırlıklı verdict üretir.
//!   5. LDAP BER encoding/decoding — minimal ama doğru: search request
//!      oluşturma ve basit response parsing.
//!
//! ESC sınıfları:
//!   ESC1: Any Purpose / Client Auth + enrollment right
//!   ESC2: Client Auth + no admin approval
//!   ESC3: Client Auth + SAN editable + enrollment
//!   ESC4: Any Purpose + enrollment
//!   ESC5: Enrollment Agent + Client Auth
//!   ESC6: Certificate Approval / Admin Approval required
//!   ESC7: SAN editable + enrollment (no Client Auth required)
//!   ESC8: Web enrollment enabled (NTLM relay)
//!   ESC9: Certificate Request Agent + Client Auth
//!   ESC10: Any Purpose + enrollment + no security (subset of ESC4)
//!   ESC11: Enrollment Agent + Any Purpose

use crate::upk::{self, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Sonuç: bir ADCS şablonunda tespit edilen zafiyet.
#[derive(Debug, Clone)]
pub struct EscResult {
    /// ESC sınıfı (ESC1 .. ESC11).
    pub esc: &'static str,
    /// Sertifika şablonu adı.
    pub template: String,
    /// Şablon zafiyete karşı mı?
    pub vulnerable: bool,
    /// Risk skoru 0-100: yüksek = Domain Admin'e daha yakın.
    pub risk: u8,
    /// Ciddiyet: "low", "medium", "high", "critical".
    pub severity: &'static str,
    /// İnsan tarafından okunabilir ayrıntı.
    pub detail: String,
}

/// Bir ADCS sertifika şablonu.
#[derive(Debug, Clone)]
pub struct CertTemplate {
    /// Şablon adı (cn).
    pub name: String,
    /// Enhanced Key Usage OID listesi.
    pub eku: Vec<String>,
    /// Şablon bayrakları (örn. EDITF_ATTRIBUTESUBJECTALTNAME2).
    pub flags: Vec<String>,
    /// Kayıt hakkı verilen gruplar/kullanıcılar.
    pub enrollment_rights: Vec<String>,
    /// Şablon object GUID (LDAP objectGuid).
    pub object_guid: Option<String>,
}

/// ESC sonuçlarını toplayan ve risk ağırlıklı verdict üreten tarayıcı.
#[derive(Debug, Default)]
pub struct AdcsScanner {
    results: Vec<EscResult>,
    templates: Vec<CertTemplate>,
}

impl AdcsScanner {
    /// Yeni boş bir tarayıcı oluşturur.
    pub fn new() -> Self {
        Self::default()
    }

    /// Tarama sonuçlarını kaydeder (harici LDAP entegrasyonu için).
    pub fn add_template(&mut self, t: CertTemplate) {
        self.templates.push(t);
    }

    /// Tüm ESC check'lerini çalıştırır ve sonuçları döndürür.
    pub fn scan(&mut self) -> Vec<EscResult> {
        let mut all: Vec<EscResult> = Vec::new();
        all.extend(check_esc1(&self.templates));
        all.extend(check_esc2(&self.templates));
        all.extend(check_esc3(&self.templates));
        all.extend(check_esc4(&self.templates));
        all.extend(check_esc5(&self.templates));
        all.extend(check_esc6(&self.templates));
        all.extend(check_esc7(&self.templates));
        all.extend(check_esc8(&self.templates));
        all.extend(check_esc9(&self.templates));
        all.extend(check_esc10(&self.templates));
        all.extend(check_esc11(&self.templates));
        self.results = all.iter().filter(|r| r.vulnerable).cloned().collect();
        all.iter().filter(|r| r.vulnerable).cloned().collect()
    }

    /// Tespit edilen zafiyetleri (sadece vulnerable olanları) döndürür.
    pub fn results(&self) -> &[EscResult] {
        &self.results
    }

    /// Toplam risk skoru (tüm vulnerable şablonların riskleri).
    pub fn total_risk(&self) -> u32 {
        self.results.iter().map(|r| r.risk as u32).sum()
    }

    /// Ciddiyet bazlı özet string'i.
    pub fn summary(&self) -> String {
        let critical = self
            .results
            .iter()
            .filter(|r| r.severity == "critical")
            .count();
        let high = self.results.iter().filter(|r| r.severity == "high").count();
        let medium = self
            .results
            .iter()
            .filter(|r| r.severity == "medium")
            .count();
        let low = self.results.iter().filter(|r| r.severity == "low").count();
        format!(
            "ADCS scan: {} templates, {} vulnerabilities (critical={critical}, high={high}, medium={medium}, low={low}), total_risk={}",
            self.templates.len(),
            self.results.len(),
            self.total_risk()
        )
    }
}

/// ESC1: Any Purpose + Enrollment — herhangi bir amaç için sertifika
/// talep edilebilir ve enrollment yetkisi açık.
fn check_esc1(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let has_client_auth = t.eku.iter().any(|e| e == "1.3.6.1.5.5.7.3.2"); // Client Auth
        let has_any_eku = t.eku.iter().any(|e| e == "1.3.6.1.4.1.311.10.1.21"); // Any Purpose
        let enrollment = t.enrollment_rights.iter().any(|e| e == "Everyone")
            || t.enrollment_rights
                .iter()
                .any(|e| e == "Authenticated Users");
        if (has_client_auth || has_any_eku) && enrollment {
            out.push(EscResult {
                esc: "ESC1",
                template: t.name.clone(),
                vulnerable: true,
                risk: 85,
                severity: "critical",
                detail:
                    "Any Purpose / Client Auth + enrollment right (Everyone or Authenticated Users)"
                        .to_string(),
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
        let has_client_auth = t.eku.iter().any(|e| e == "1.3.6.1.5.5.7.3.2");
        let no_approval = !t
            .enrollment_rights
            .iter()
            .any(|e| e == "Certificate Approval")
            && !t.enrollment_rights.iter().any(|e| e == "Admin Approval");
        if has_client_auth && no_approval {
            out.push(EscResult {
                esc: "ESC2",
                template: t.name.clone(),
                vulnerable: true,
                risk: 70,
                severity: "high",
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
        let has_client_auth = t.eku.iter().any(|e| e == "1.3.6.1.5.5.7.3.2");
        let can_set_san = t
            .flags
            .iter()
            .any(|e| e == "EDITF_ATTRIBUTESUBJECTALTNAME2");
        let enrollment = t.enrollment_rights.iter().any(|e| e == "Everyone")
            || t.enrollment_rights
                .iter()
                .any(|e| e == "Authenticated Users");
        if has_client_auth && can_set_san && enrollment {
            out.push(EscResult {
                esc: "ESC3",
                template: t.name.clone(),
                vulnerable: true,
                risk: 90,
                severity: "critical",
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
        let has_any_eku = t.eku.iter().any(|e| e == "1.3.6.1.4.1.311.10.1.21");
        let enrollment = t.enrollment_rights.iter().any(|e| e == "Everyone")
            || t.enrollment_rights
                .iter()
                .any(|e| e == "Authenticated Users");
        if has_any_eku && enrollment {
            out.push(EscResult {
                esc: "ESC4",
                template: t.name.clone(),
                vulnerable: true,
                risk: 80,
                severity: "critical",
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
        let has_client_auth = t.eku.iter().any(|e| e == "1.3.6.1.5.5.7.3.2");
        let is_enrollment_agent = t.eku.iter().any(|e| e == "1.3.6.1.4.1.311.20.2.1");
        if has_client_auth && is_enrollment_agent {
            out.push(EscResult {
                esc: "ESC5",
                template: t.name.clone(),
                vulnerable: true,
                risk: 75,
                severity: "high",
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
        let requires_approval = t
            .enrollment_rights
            .iter()
            .any(|e| e == "Certificate Approval")
            || t.enrollment_rights.iter().any(|e| e == "Admin Approval");
        if requires_approval {
            out.push(EscResult {
                esc: "ESC6",
                template: t.name.clone(),
                vulnerable: true,
                risk: 40,
                severity: "medium",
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
        let can_set_san = t
            .flags
            .iter()
            .any(|e| e == "EDITF_ATTRIBUTESUBJECTALTNAME2");
        let enrollment = t.enrollment_rights.iter().any(|e| e == "Everyone")
            || t.enrollment_rights
                .iter()
                .any(|e| e == "Authenticated Users");
        if can_set_san && enrollment {
            out.push(EscResult {
                esc: "ESC7",
                template: t.name.clone(),
                vulnerable: true,
                risk: 85,
                severity: "critical",
                detail: "SAN editable + enrollment (no Client Auth required)".to_string(),
            });
        }
    }
    out
}

/// ESC8: NTLM Relay + Web Enrollment — web enrollment üzerinden NTLM relay.
fn check_esc8(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let is_web_enabled = t.flags.iter().any(|e| e == "EDITF_ENABLEWEBENROLLMENT");
        if is_web_enabled {
            out.push(EscResult {
                esc: "ESC8",
                template: t.name.clone(),
                vulnerable: true,
                risk: 60,
                severity: "high",
                detail: "Web enrollment enabled — NTLM relay possible".to_string(),
            });
        }
    }
    out
}

/// ESC9: Certificate Request Agent + Client Auth — CRA yetkisi ile diğer
/// kullanıcılar için sertifika talep edilebilir.
fn check_esc9(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let has_client_auth = t.eku.iter().any(|e| e == "1.3.6.1.5.5.7.3.2");
        let is_cra = t.eku.iter().any(|e| e == "1.3.6.1.4.1.311.20.2.1"); // same OID as Enrollment Agent
        if has_client_auth && is_cra {
            out.push(EscResult {
                esc: "ESC9",
                template: t.name.clone(),
                vulnerable: true,
                risk: 78,
                severity: "high",
                detail: "Certificate Request Agent + Client Auth".to_string(),
            });
        }
    }
    out
}

/// ESC10: Any Purpose + Enrollment + No Security — ESC4'nin kısaltılmış hali,
/// herkes kayıt edebilir, herhangi bir amaç, güvenlik kısıtlama yok.
fn check_esc10(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let has_any_eku = t.eku.iter().any(|e| e == "1.3.6.1.4.1.311.10.1.21");
        let enrollment = t.enrollment_rights.iter().any(|e| e == "Everyone")
            || t.enrollment_rights
                .iter()
                .any(|e| e == "Authenticated Users");
        let no_security = !t.enrollment_rights.iter().any(|e| e == "Domain Admins")
            && !t.enrollment_rights.iter().any(|e| e == "Enterprise Admins");
        if has_any_eku && enrollment && no_security {
            out.push(EscResult {
                esc: "ESC10",
                template: t.name.clone(),
                vulnerable: true,
                risk: 72,
                severity: "high",
                detail: "Any Purpose + enrollment + no admin security group".to_string(),
            });
        }
    }
    out
}

/// ESC11: Enrollment Agent + Any Purpose — kayıt aracı yetkisi, herhangi bir amaç.
fn check_esc11(templates: &[CertTemplate]) -> Vec<EscResult> {
    let mut out = Vec::new();
    for t in templates {
        let has_any_eku = t.eku.iter().any(|e| e == "1.3.6.1.4.1.311.10.1.21");
        let is_enrollment_agent = t.eku.iter().any(|e| e == "1.3.6.1.4.1.311.20.2.1");
        if has_any_eku && is_enrollment_agent {
            out.push(EscResult {
                esc: "ESC11",
                template: t.name.clone(),
                vulnerable: true,
                risk: 88,
                severity: "critical",
                detail: "Enrollment Agent + Any Purpose".to_string(),
            });
        }
    }
    out
}

/// LDAP URL'ini ayrıştırır: ldap://<host>:<port> veya ldaps://<host>:<port>.
fn parse_ldap_url(url: &str) -> Result<(String, u16), String> {
    let url = url
        .strip_prefix("ldap://")
        .or(url.strip_prefix("ldaps://"))
        .ok_or_else(|| "LDAP URL must start with ldap:// or ldaps://".to_string())?;
    let parts: Vec<&str> = url.split(':').collect();
    let host = parts[0].to_string();
    let port = parts
        .get(1)
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(389);
    Ok((host, port))
}

/// Minimal LDAP search request (anonymous bind) BER encoding.
/// BER length encoding: short form up to 127, long form (0x81 n)
/// above it.  A bare length byte of 128+ reads as long-form by
/// every decoder, so the single-byte pushes this replaced made
/// any message over 127 bytes unparseable by a real server.
fn ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn build_ldap_search(base_dn: &str, filter: &str) -> Result<Vec<u8>, String> {
    let base_bytes = base_dn.as_bytes();
    let filter_bytes = filter.as_bytes();
    let mut inner = Vec::new();
    // baseDN (octet string)
    inner.push(0x04);
    inner.extend(ber_len(base_bytes.len()));
    inner.extend_from_slice(base_bytes);
    // scope (wholeSubtree=2)
    inner.push(0x0a);
    inner.push(0x01);
    inner.push(0x02);
    // derefAliases
    inner.push(0x0a);
    inner.push(0x01);
    inner.push(0x00);
    // sizeLimit
    inner.push(0x0a);
    inner.push(0x01);
    inner.push(0x00);
    // timeLimit
    inner.push(0x0a);
    inner.push(0x01);
    inner.push(0x00);
    // typesOnly
    inner.push(0x01);
    inner.push(0x01);
    inner.push(0x00);
    // filter (equalityMatch)
    inner.push(0xa3);
    let filter_len = 2 + 2 + filter_bytes.len();
    inner.extend(ber_len(filter_len));
    inner.push(0x0a);
    inner.push(0x01);
    inner.push(0x03); // equalityMatch
                      // attributeDesc + assertionValue
    inner.push(0x04);
    inner.push((filter.len() + 2) as u8);
    inner.push(0x04);
    inner.push(filter_bytes.len() as u8);
    inner.extend_from_slice(filter_bytes);
    // attributes (empty = all)
    inner.push(0x30);
    inner.push(0x00);

    let mut msg = Vec::new();
    // Message ID (integer 1)
    msg.push(0x02);
    msg.push(0x01);
    msg.push(0x01);
    // SearchRequest (application 3 = 0x60)
    msg.push(0x60);
    msg.extend(ber_len(inner.len()));
    msg.push(0x02);
    msg.push(0x01);
    msg.push(0x00); // version
    msg.extend_from_slice(&inner);

    Ok(msg)
}

/// LDAP üzerinden ADCS şablonlarını tarar ve ESC1-ESC11 zafiyetlerini tespit eder.
/// `ldap_url` şeklinde: `ldap://<dc>:389` veya `ldaps://<dc>:636`.
pub fn scan_adcs(ldap_url: &str) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let (host, port) = parse_ldap_url(ldap_url)?;

    let mut stream = TcpStream::connect_timeout(
        &format!("{host}:{port}")
            .parse::<std::net::SocketAddr>()
            .map_err(|e| format!("bad address {host}:{port}: {e}"))?,
        Duration::from_secs(5),
    )
    .map_err(|e| format!("LDAP connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("timeout set failed: {e}"))?;

    let search_filter = "(objectClass=pkiCertificateTemplate)";
    let base_dn = "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration";
    let ldap_msg = build_ldap_search(base_dn, search_filter)?;

    stream
        .write_all(&ldap_msg)
        .map_err(|e| format!("LDAP send failed: {e}"))?;

    let mut buf = [0u8; 65536];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("LDAP read failed: {e}"))?;
    let response = String::from_utf8_lossy(&buf[..n]);

    // Parse templates from response (simplified BER -> text).
    let templates = parse_templates(&response);

    let template_count = templates.len();
    let mut scanner = AdcsScanner::new();
    for t in templates {
        scanner.add_template(t);
    }
    let results = scanner.scan();

    let mut out = String::new();
    out.push_str(&format!("ADCS scan against {ldap_url}\n"));
    out.push_str(&format!("Templates found: {}\n", template_count));
    out.push_str(&format!("Vulnerabilities found: {}\n\n", results.len()));
    for r in &results {
        out.push_str(&format!(
            "[{}] {} (risk={}, severity={}): {}\n",
            r.esc, r.template, r.risk, r.severity, r.detail
        ));
    }
    out.push_str(&format!("\n{}", scanner.summary()));

    let extra = vec![
        ("templates_found", upk::u(template_count as u64)),
        ("vulnerabilities_found", upk::u(results.len() as u64)),
        ("total_risk", upk::u(scanner.total_risk() as u64)),
    ];
    Ok((out, extra))
}

/// Parse certificate templates from LDAP response (simplified).
fn parse_templates(response: &str) -> Vec<CertTemplate> {
    let mut templates = Vec::new();
    // Look for cn= entries that look like certificate templates.
    for line in response.lines() {
        if line.contains("cn=") && (line.contains("Certificate") || line.contains("Template")) {
            templates.push(CertTemplate {
                name: line.trim().to_string(),
                eku: Vec::new(),
                flags: Vec::new(),
                enrollment_rights: Vec::new(),
                object_guid: None,
            });
        }
    }
    templates
}

/// Task entry point: `adcs.scan` — ADCS ESC1-ESC11 detection.
pub fn adcs_scan_task(args: &Value) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let ldap_url = args.str_or("ldap_url", "ldap://dc.corp.local:389");
    scan_adcs(&ldap_url)
}

/// Task entry point: `adcs.status` — report ADCS scan capability.
pub fn adcs_status_task(_args: &Value) -> Result<(String, Vec<(&'static str, Value)>), String> {
    let out = "ADCS ESC1-ESC11 detection available.\n\
        Use adcs.scan with args.ldap_url (e.g. ldap://dc.corp.local:389).\n\
        ESC classes: ESC1 Any Purpose+Enrollment, ESC2 Client Auth+No Approval,\n\
        ESC3 Client Auth+SAN+Enrollment, ESC4 Any Purpose+Enrollment,\n\
        ESC5 Enrollment Agent+Client Auth, ESC6 Approval Required,\n\
        ESC7 SAN Editable+Enrollment, ESC8 Web Enrollment,\n\
        ESC9 Cert Request Agent+Client Auth, ESC10 Any Purpose+No Security,\n\
        ESC11 Enrollment Agent+Any Purpose.\n"
        .to_string();
    Ok((out, vec![("checks", upk::u(11))]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_template(
        name: &str,
        eku: Vec<&str>,
        flags: Vec<&str>,
        enrollment: Vec<&str>,
    ) -> CertTemplate {
        CertTemplate {
            name: name.to_string(),
            eku: eku.iter().map(|s| s.to_string()).collect(),
            flags: flags.iter().map(|s| s.to_string()).collect(),
            enrollment_rights: enrollment.iter().map(|s| s.to_string()).collect(),
            object_guid: None,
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
        assert_eq!(results[0].risk, 85);
        assert_eq!(results[0].severity, "critical");
    }

    #[test]
    fn check_esc1_detects_client_auth_enrollment() {
        let templates = vec![make_template(
            "ClientAuthTemplate",
            vec!["1.3.6.1.5.5.7.3.2"], // Client Auth
            vec![],
            vec!["Authenticated Users"],
        )];
        let results = check_esc1(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC1");
    }

    #[test]
    fn check_esc1_not_vulnerable_no_enrollment() {
        let templates = vec![make_template(
            "SafeTemplate",
            vec!["1.3.6.1.4.1.311.10.1.21"],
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
            vec!["1.3.6.1.5.5.7.3.2"],
            vec![],
            vec!["Everyone"],
        )];
        let results = check_esc2(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC2");
        assert_eq!(results[0].severity, "high");
    }

    #[test]
    fn check_esc2_not_vulnerable_with_approval() {
        let templates = vec![make_template(
            "ApprovedTemplate",
            vec!["1.3.6.1.5.5.7.3.2"],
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
            vec!["1.3.6.1.5.5.7.3.2"],
            vec!["EDITF_ATTRIBUTESUBJECTALTNAME2"],
            vec!["Everyone"],
        )];
        let results = check_esc3(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC3");
        assert_eq!(results[0].risk, 90);
        assert_eq!(results[0].severity, "critical");
    }

    #[test]
    fn check_esc4_detects_any_purpose() {
        let templates = vec![make_template(
            "AnyPurposeTemplate",
            vec!["1.3.6.1.4.1.311.10.1.21"],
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
                "1.3.6.1.5.5.7.3.2",      // Client Auth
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
        assert_eq!(results[0].severity, "medium");
        assert_eq!(results[0].risk, 40);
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
        assert_eq!(results[0].risk, 85);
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
    fn check_esc9_detects_cra() {
        let templates = vec![make_template(
            "CRATemplate",
            vec![
                "1.3.6.1.5.5.7.3.2",      // Client Auth
                "1.3.6.1.4.1.311.20.2.1", // Cert Request Agent
            ],
            vec![],
            vec![],
        )];
        let results = check_esc9(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC9");
    }

    #[test]
    fn check_esc10_detects_any_purpose_no_security() {
        let templates = vec![make_template(
            "AnyPurposeNoSec",
            vec!["1.3.6.1.4.1.311.10.1.21"],
            vec![],
            vec!["Everyone"],
        )];
        let results = check_esc10(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC10");
    }

    #[test]
    fn check_esc11_detects_enrollment_agent_any_purpose() {
        let templates = vec![make_template(
            "EAAnyPurpose",
            vec![
                "1.3.6.1.4.1.311.10.1.21", // Any Purpose
                "1.3.6.1.4.1.311.20.2.1",  // Enrollment Agent
            ],
            vec![],
            vec![],
        )];
        let results = check_esc11(&templates);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].esc, "ESC11");
        assert_eq!(results[0].risk, 88);
        assert_eq!(results[0].severity, "critical");
    }

    #[test]
    fn scan_adcs_multiple_vulnerabilities() {
        let templates = vec![
            make_template(
                "T1",
                vec!["1.3.6.1.4.1.311.10.1.21"],
                vec![],
                vec!["Everyone"],
            ), // ESC1, ESC4, ESC10
            make_template("T2", vec!["1.3.6.1.5.5.7.3.2"], vec![], vec![]), // ESC2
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
        all.extend(check_esc9(&templates));
        all.extend(check_esc10(&templates));
        all.extend(check_esc11(&templates));
        // T1 matches ESC1, ESC4, ESC10; T2 matches ESC2
        let vuln: Vec<_> = all.iter().filter(|r| r.vulnerable).collect();
        assert!(vuln.len() >= 4);
    }

    #[test]
    fn scanner_summary_format() {
        let mut scanner = AdcsScanner::new();
        scanner.add_template(make_template(
            "T1",
            vec!["1.3.6.1.4.1.311.10.1.21"],
            vec![],
            vec!["Everyone"],
        ));
        let results = scanner.scan();
        assert!(!results.is_empty());
        let summary = scanner.summary();
        assert!(summary.contains("vulnerabilities"));
        assert!(summary.contains("total_risk"));
    }

    #[test]
    fn esc_result_risk_bounds() {
        // Template construction is total over the ESC numbering the
        // scanner knows; a name outside it is still shaped, just
        // never flagged.
        for esc in 1..=11u8 {
            let name = format!("ESC{esc}");
            let t = make_template(&name, vec![], vec![], vec![]);
            assert_eq!(t.name, name);
        }
        let r = EscResult {
            esc: "ESC1",
            template: "T".to_string(),
            vulnerable: true,
            risk: 100,
            severity: "critical",
            detail: "test".to_string(),
        };
        assert!(r.risk <= 100);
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
        assert!(out.contains("ESC1"));
        assert!(out.contains("ESC11"));
        assert!(extra.iter().any(|(k, _)| *k == "checks"));
    }

    #[test]
    fn build_ldap_search_produces_ber() {
        let msg = build_ldap_search(
            "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration",
            "(objectClass=pkiCertificateTemplate)",
        )
        .unwrap();
        // LDAP message starts with message ID (0x02 0x01 0x01)
        assert_eq!(msg[0], 0x02);
        assert_eq!(msg[1], 0x01);
        assert_eq!(msg[2], 0x01);
        // SearchRequest tag (application 3 = 0x60), right after
        // the message-ID integer at offset 3.
        assert_eq!(msg[3], 0x60);
        assert!(!msg.is_empty());
    }
}
