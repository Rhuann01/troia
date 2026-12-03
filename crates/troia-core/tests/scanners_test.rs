use troia_core::scanners::{
    parse_gitleaks_json, parse_nmap_open_ports, parse_nuclei_jsonl, parse_semgrep_json,
    parse_trivy_json,
};

#[test]
fn test_gitleaks_and_trivy_parsers() {
    let gl = r#"[{"RuleID":"stripe-access-token","File":"src/pay.ts","StartLine":12,"Secret":"sk_live_51ABC1234567890"}]"#;
    let gl_res = parse_gitleaks_json(gl, "/repo");
    assert_eq!(gl_res.len(), 1);
    assert_eq!(gl_res[0].severity, "critical");
    assert!(gl_res[0].title.contains("stripe-access-token"));

    let trivy = r#"{"Results":[{"Target":"package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-1234","PkgName":"express","InstalledVersion":"4.17.1","FixedVersion":"4.19.2","Severity":"HIGH","Title":"Open Redirect"}]}]}"#;
    let tr_res = parse_trivy_json(trivy, "/repo");
    assert_eq!(tr_res.len(), 1);
    assert_eq!(tr_res[0].severity, "high");
    assert!(tr_res[0].title.contains("CVE-2024-1234"));
}

#[test]
fn test_semgrep_nuclei_and_nmap_parsers() {
    let sg = r#"{"results":[{"check_id":"javascript.express.sql-injection","path":"api/users.ts","start":{"line":42},"extra":{"message":"SQLi risk","severity":"ERROR"}}]}"#;
    let sg_res = parse_semgrep_json(sg, "/repo");
    assert_eq!(sg_res.len(), 1);
    assert_eq!(sg_res[0].severity, "high");

    let nuc = "{\"template-id\":\"exposed-panel\",\"matched-at\":\"https://app.test/admin\",\"info\":{\"name\":\"Admin Panel\",\"severity\":\"medium\",\"description\":\"Panel exposed\"}}\n";
    let nuc_res = parse_nuclei_jsonl(nuc);
    assert_eq!(nuc_res.len(), 1);
    assert_eq!(nuc_res[0].severity, "medium");

    let nmap = "80/tcp  open  http\n443/tcp open  https\n";
    let nm_res = parse_nmap_open_ports(nmap, "app.test");
    assert_eq!(nm_res.len(), 1);
    assert!(nm_res[0].title.contains("2 ports"));
}
