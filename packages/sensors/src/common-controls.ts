import type { MappedControl } from "@senseready/schema";

/**
 * Reusable CIS Controls v8 / NIST CSF 2.0 / ISO 27001:2022 controls shared by
 * the ingest sensors. Because the planner buckets by (cis, nist, iso, title), a
 * Prowler encryption finding and a vuln-scanner TLS finding that both map to
 * CRYPTO_IN_TRANSIT deterministically aggregate onto one control row.
 */

export const SECURE_CONFIG: MappedControl = {
  cis: "CIS 4.1",
  nist: "PR.PS-01",
  iso: "A.8.9",
  title: "Secure configuration baseline",
  rationale: "A resource or service deviates from its secure configuration baseline.",
  treatment: "Apply the hardening baseline for the resource, remove the misconfiguration, and re-scan to confirm.",
};

export const VULN_MGMT: MappedControl = {
  cis: "CIS 7.4",
  nist: "ID.RA-01",
  iso: "A.8.8",
  title: "Vulnerability management",
  rationale: "A known vulnerability (CVE/advisory) is present on an in-scope asset.",
  treatment: "Patch or mitigate the affected component within SLA, record an exception if delayed, and verify with a follow-up scan.",
};

export const IAM_LEAST_PRIVILEGE: MappedControl = {
  cis: "CIS 6.8",
  nist: "PR.AA-05",
  iso: "A.8.2",
  title: "Identity and access — least privilege",
  rationale: "An identity, role, or policy grants more access than required.",
  treatment: "Right-size the permission to least privilege, enforce MFA on privileged access, and review access regularly.",
};

export const AUDIT_LOGGING: MappedControl = {
  cis: "CIS 8.5",
  nist: "DE.CM-01",
  iso: "A.8.15",
  title: "Security logging and monitoring",
  rationale: "Required audit logging or monitoring is disabled, incomplete, or unmonitored.",
  treatment: "Enable and centralize audit logs for the resource, set retention, and alert on the relevant events.",
};

export const CRYPTO_IN_TRANSIT: MappedControl = {
  cis: "CIS 3.10",
  nist: "PR.DS-02",
  iso: "A.8.24",
  title: "Cryptographic protection in transit",
  rationale: "Data or secrets can move without modern TLS / strong ciphers.",
  treatment: "Require TLS 1.2+, disable plaintext protocols, and replace weak ciphers on the affected endpoints.",
};

export const CRYPTO_AT_REST: MappedControl = {
  cis: "CIS 3.11",
  nist: "PR.DS-01",
  iso: "A.8.24",
  title: "Encryption of data at rest",
  rationale: "Stored data or backups are not encrypted at rest.",
  treatment: "Enable encryption at rest (managed keys or KMS/CMK) on the resource and verify enforcement.",
};

export const NETWORK_SECURITY: MappedControl = {
  cis: "CIS 12.2",
  nist: "PR.IR-01",
  iso: "A.8.20",
  title: "Network security and segmentation",
  rationale: "A network control (exposure, segmentation, or firewalling) is weak or overly permissive.",
  treatment: "Restrict exposure to required sources, segment the network, and remove overly permissive rules.",
};

export const DATA_PROTECTION: MappedControl = {
  cis: "CIS 3.3",
  nist: "PR.DS-01",
  iso: "A.8.3",
  title: "Data access and protection",
  rationale: "Data is over-shared or accessible beyond its intended audience.",
  treatment: "Restrict access to least privilege, review sharing settings, and classify/label sensitive data.",
};

export const SECRETS_MGMT: MappedControl = {
  cis: "CIS 5.2",
  nist: "PR.AA-01",
  iso: "A.8.5",
  title: "Secrets management",
  rationale: "A credential or secret is exposed in source, config, or infrastructure.",
  treatment: "Rotate the exposed secret, move it to a vault, and add secret scanning to CI.",
};

export const SUPPLY_CHAIN: MappedControl = {
  cis: "CIS 16.6",
  nist: "ID.RA-09",
  iso: "A.8.28",
  title: "Software supply chain security",
  rationale: "A third-party dependency or component carries a known vulnerability.",
  treatment: "Upgrade or replace the vulnerable dependency, add SCA gating to CI, and track remaining exceptions.",
};

export const SECURE_DEVELOPMENT: MappedControl = {
  cis: "CIS 16.1",
  nist: "PR.PS-06",
  iso: "A.8.25",
  title: "Secure development and infrastructure as code",
  rationale: "An infrastructure-as-code or application-config check failed before deployment.",
  treatment: "Fix the IaC/app misconfiguration in the template, add the policy check to CI, and redeploy.",
};

export const PRIVILEGED_ACCESS_TIERING: MappedControl = {
  cis: "CIS 5.4",
  nist: "PR.AA-05",
  iso: "A.8.2",
  title: "Privileged access tiering (Tier 0 protection)",
  rationale: "A non-Tier 0 principal has a privilege-escalation path into a Tier 0 asset.",
  treatment: "Promote the principal into a managed Tier 0 or remove the excessive permission to close the path.",
};

export const CONTAINER_SECURITY: MappedControl = {
  cis: "CIS 16.11",
  nist: "PR.PS-01",
  iso: "A.8.9",
  title: "Container and image security",
  rationale: "A container image carries a known vulnerability or insecure configuration.",
  treatment: "Rebuild on a patched base image, remove the misconfiguration, and gate images in CI before release.",
};

// --- Controls added to close CIS v8.1 blind spots (Controls 1, 10, 11, 12, 14, 15, 17, 18) ---

export const ASSET_INVENTORY: MappedControl = {
  cis: "CIS 1.1",
  nist: "ID.AM-01",
  iso: "A.5.9",
  title: "Enterprise asset inventory",
  rationale: "An enterprise asset is unmanaged, unauthorized, or missing from the authoritative inventory.",
  treatment: "Add the asset to the inventory and assign an owner, or remove/authorize the unmanaged device.",
};

export const DATA_RECOVERY: MappedControl = {
  cis: "CIS 11.1",
  nist: "PR.DS-11",
  iso: "A.8.13",
  title: "Data backup and recovery",
  rationale: "A system's backup is missing, failing, unencrypted, or has never been recovery-tested.",
  treatment: "Restore automated, encrypted backups on the required schedule and validate recovery with periodic restore tests.",
};

export const ENDPOINT_PROTECTION: MappedControl = {
  cis: "CIS 10.7",
  nist: "DE.CM-01",
  iso: "A.8.7",
  title: "Endpoint detection and response",
  rationale: "An endpoint shows a malware/behavioral detection or lacks managed EDR coverage.",
  treatment: "Contain the endpoint, remediate the detection, and ensure managed EDR coverage across all assets.",
};

export const NETWORK_DEVICE_MGMT: MappedControl = {
  cis: "CIS 12.4",
  nist: "PR.PS-01",
  iso: "A.8.20",
  title: "Secure network device configuration",
  rationale: "A network device configuration deviates from the secure/hardened baseline.",
  treatment: "Apply the hardened device configuration baseline, manage changes, and re-audit the device.",
};

export const SECURITY_AWARENESS: MappedControl = {
  cis: "CIS 14.1",
  nist: "PR.AT-01",
  iso: "A.6.3",
  title: "Security awareness and training",
  rationale: "Personnel have not completed required security awareness training or failed phishing simulations.",
  treatment: "Assign and track role-based awareness training to completion and remediate repeat phishing failures.",
};

export const SERVICE_PROVIDER_MGMT: MappedControl = {
  cis: "CIS 15.1",
  nist: "GV.SC-07",
  iso: "A.5.19",
  title: "Service provider management",
  rationale: "A third-party service provider carries elevated risk or lacks required security assurances.",
  treatment: "Review the provider's security rating and contractual assurances; remediate or offboard high-risk vendors.",
};

export const INCIDENT_RESPONSE: MappedControl = {
  cis: "CIS 17.1",
  nist: "RS.MA-01",
  iso: "A.5.24",
  title: "Incident response management",
  rationale: "An incident-response process, role assignment, or capability is missing or untested.",
  treatment: "Document and assign incident-response roles, maintain contacts, and exercise the plan regularly.",
};

export const PENETRATION_TESTING: MappedControl = {
  cis: "CIS 18.1",
  nist: "ID.IM-02",
  iso: "A.8.29",
  title: "Penetration testing and remediation",
  rationale: "A penetration-test finding is open, or a recurring penetration-testing program is not established.",
  treatment: "Remediate the finding within SLA and maintain a recurring internal/external penetration-testing program.",
};

// --- External attack surface / OSINT (passive, authorized public-source discovery) ---

export const CREDENTIAL_EXPOSURE: MappedControl = {
  cis: "CIS 5.2",
  nist: "PR.AA-01",
  iso: "A.5.17",
  title: "Compromised credential monitoring",
  rationale: "An organizational credential appears in a public third-party breach and may be reused.",
  treatment: "Force a reset of the exposed account, block reuse of the breached password, and enforce MFA.",
};
