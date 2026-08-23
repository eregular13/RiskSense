import type { MappedControl } from "@senseready/schema";

export type MappingRule = {
  id: string;
  cwe?: string[];
  tags?: string[];
  sources?: Array<
    | "nuclei"
    | "security_onion"
    | "openant"
    | "external"
    | "scuba"
    | "purple_knight"
    | "forest_druid"
  >;
  control: MappedControl;
};

export const CONTROL_CATALOG: MappingRule[] = [
  {
    id: "sql-injection",
    cwe: ["CWE-89", "CWE-943"],
    tags: ["sqli", "injection"],
    control: {
      cis: "CIS 16.12",
      nist: "PR.PS-06",
      iso: "A.8.28",
      title: "Secure coding — injection resistance",
      rationale: "Input reaches a query interpreter without parameterization.",
      treatment:
        "Replace dynamic SQL with parameterized queries, add SAST gates on the payment and auth services, and retest before release.",
    },
  },
  {
    id: "xss",
    cwe: ["CWE-79"],
    tags: ["xss"],
    control: {
      cis: "CIS 16.11",
      nist: "PR.PS-06",
      iso: "A.8.28",
      title: "Output encoding and content security policy",
      rationale: "Untrusted content is rendered in a browser context.",
      treatment:
        "Apply contextual output encoding, ship a strict CSP, and cover the affected views with automated regression tests.",
    },
  },
  {
    id: "path-traversal",
    cwe: ["CWE-22"],
    tags: ["lfi", "traversal"],
    control: {
      cis: "CIS 16.9",
      nist: "PR.PS-01",
      iso: "A.8.26",
      title: "Application file access control",
      rationale: "User-controlled paths can escape the intended directory.",
      treatment:
        "Canonicalize paths, reject .. sequences, and serve files only from an allowlisted store.",
    },
  },
  {
    id: "hardcoded-secret",
    cwe: ["CWE-798", "CWE-259"],
    tags: ["secret", "hardcoded"],
    control: {
      cis: "CIS 5.2",
      nist: "PR.AA-01",
      iso: "A.8.5",
      title: "Secrets management",
      rationale: "Credentials are embedded in source or config.",
      treatment:
        "Rotate the exposed secret, move it to a vault, and add secret scanning to CI.",
    },
  },
  {
    id: "broken-auth",
    cwe: ["CWE-287", "CWE-384", "CWE-307"],
    tags: ["auth", "login", "bruteforce"],
    control: {
      cis: "CIS 6.2",
      nist: "PR.AA-03",
      iso: "A.8.5",
      title: "Authentication strength and lockout",
      rationale: "Authentication events show weak controls or password spraying.",
      treatment:
        "Enforce MFA on internet-facing apps, lock out or throttle repeated failures, and review identity logs daily.",
    },
  },
  {
    id: "cleartext",
    cwe: ["CWE-319", "CWE-326", "CWE-327"],
    tags: ["ssl", "tls", "cleartext", "unencrypted", "http"],
    control: {
      cis: "CIS 3.10",
      nist: "PR.DS-02",
      iso: "A.8.24",
      title: "Cryptographic protection in transit",
      rationale: "Traffic or secrets move without modern TLS.",
      treatment:
        "Disable plain HTTP, require TLS 1.2+, and replace weak ciphers on the affected listeners.",
    },
  },
  {
    id: "misconfig",
    cwe: ["CWE-16", "CWE-200"],
    tags: ["misconfig", "exposure", "exposures", "headers", "config", "files"],
    control: {
      cis: "CIS 4.1",
      nist: "PR.PS-01",
      iso: "A.8.9",
      title: "Secure configuration baseline",
      rationale: "Service configuration discloses data or lacks hardening headers.",
      treatment:
        "Apply the hardening baseline, remove default files and version banners, and monitor for drift.",
    },
  },
  {
    id: "known-vuln",
    cwe: ["CWE-1395"],
    tags: ["cve", "cves", "vuln", "outdated"],
    control: {
      cis: "CIS 7.4",
      nist: "ID.RA-01",
      iso: "A.8.8",
      title: "Vulnerability management",
      rationale: "A known CVE or outdated component is present on a scoped asset.",
      treatment:
        "Patch or isolate the component, record the exception if delayed, and verify with a follow-up scan.",
    },
  },
  {
    id: "ssrf",
    cwe: ["CWE-918"],
    tags: ["ssrf"],
    control: {
      cis: "CIS 13.4",
      nist: "PR.PS-06",
      iso: "A.8.22",
      title: "Outbound request control",
      rationale: "The application can be induced to fetch attacker-controlled URLs.",
      treatment:
        "Allowlist destinations for server-side fetches and block link-local and cloud metadata ranges.",
    },
  },
  {
    id: "upload",
    cwe: ["CWE-434"],
    tags: ["upload"],
    control: {
      cis: "CIS 16.10",
      nist: "PR.PS-02",
      iso: "A.8.26",
      title: "File upload restrictions",
      rationale: "Unrestricted file upload increases malware and RCE risk.",
      treatment:
        "Constrain types, scan uploads, and store them outside the web root.",
    },
  },
  {
    id: "csrf",
    cwe: ["CWE-352"],
    tags: ["csrf"],
    control: {
      cis: "CIS 16.5",
      nist: "PR.PS-06",
      iso: "A.8.25",
      title: "Cross-site request forgery defenses",
      rationale: "State-changing requests lack anti-forgery tokens or SameSite cookies.",
      treatment:
        "Add anti-CSRF tokens to browser forms and set SameSite=Lax or Strict on session cookies.",
    },
  },
  {
    id: "cmdi",
    cwe: ["CWE-77", "CWE-78", "CWE-94"],
    tags: ["rce", "command-injection"],
    control: {
      cis: "CIS 16.13",
      nist: "PR.PS-06",
      iso: "A.8.28",
      title: "OS command and code injection resistance",
      rationale: "Untrusted data reaches a command interpreter or dynamic evaluator.",
      treatment:
        "Remove shell execution, use safe APIs, and add code-review gates on the affected module.",
    },
  },
  {
    id: "logging-gap",
    tags: ["logging", "audit", "missing-logs"],
    sources: ["security_onion"],
    control: {
      cis: "CIS 8.2",
      nist: "DE.CM-01",
      iso: "A.8.15",
      title: "Security logging coverage",
      rationale: "Detection telemetry is missing, delayed, or incomplete.",
      treatment:
        "Restore the sensor, verify log shipping, and alert on collector silence longer than 15 minutes.",
    },
  },
  {
    id: "detection-engineering",
    tags: ["alert", "ids", "beacon", "c2", "dns", "exfil"],
    sources: ["security_onion"],
    control: {
      cis: "CIS 13.3",
      nist: "DE.AE-03",
      iso: "A.8.16",
      title: "Network monitoring and correlation",
      rationale: "NSM alerts indicate suspicious east-west or egress activity.",
      treatment:
        "Tune the detection, confirm the asset owner, and add blocking or tighter egress policy if the behavior is malicious.",
    },
  },
  {
    id: "malware",
    tags: ["malware", "av", "endpoint"],
    sources: ["security_onion"],
    control: {
      cis: "CIS 10.1",
      nist: "DE.CM-09",
      iso: "A.8.7",
      title: "Malware protection",
      rationale: "Endpoint or network detections suggest malicious code.",
      treatment:
        "Isolate the host, collect forensic evidence, and verify EDR coverage on the subnet.",
    },
  },
  {
    id: "inventory",
    tags: ["inventory", "tech", "tech-detect", "nmap"],
    control: {
      cis: "CIS 2.2",
      nist: "ID.AM-02",
      iso: "A.5.9",
      title: "Software and service inventory",
      rationale: "Exposed services or tech stacks are not yet in the CMDB.",
      treatment:
        "Register the asset in ITSM, assign an owner, and confirm it belongs in the assessment scope.",
    },
  },
  {
    id: "ssdlc",
    sources: ["openant"],
    control: {
      cis: "CIS 16.2",
      nist: "PR.PS-06",
      iso: "A.8.25",
      title: "Secure development lifecycle",
      rationale: "Code review / LLM-assisted analysis found a verified weakness.",
      treatment:
        "Track the finding in the engineering backlog, require a security review on the pull request, and re-ingest the OpenAnt report after the fix.",
    },
  },
];

export const FALLBACK_CONTROL: MappedControl = {
  cis: "CIS 7.5",
  nist: "ID.RA-04",
  iso: "A.8.8",
  title: "Technical vulnerability review",
  rationale: "The finding does not match a more specific control and should still enter vulnerability management.",
  treatment:
    "Triage with the asset owner, assign a remediation due date, and keep the scan evidence with the risk record.",
};
