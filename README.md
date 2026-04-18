# ⚠️ Software Supply Chain Attack Simulation

> **Offensive security research demonstrating CI/CD propagation risks through a malicious Python package**
> MSc Cybersecurity research project — Central University of Tunis, 2025

---

## 📋 Overview

This project simulates a realistic **software supply chain attack** by demonstrating how a compromised dependency can propagate backdoor payloads through automated CI/CD pipelines into downstream consumers. The research documents attacker techniques, defender blind spots, and concrete mitigations aligned with industry frameworks (NIST SSDF, SLSA, OWASP).

**Audience:** DevSecOps engineers, security architects, pipeline maintainers, open-source maintainers.

---

## 🎯 Research Objectives

- Demonstrate how a malicious package published to a package registry can reach production
- Map the **full attack chain** from package publication to post-exploitation
- Analyse detection gaps across the CI/CD pipeline
- Validate mitigation controls (SBOM, dependency pinning, signing, SAST/DAST gates)
- Contribute defensive playbooks usable by small and mid-size engineering teams

---

## 🧭 Attack Chain Walkthrough

```
┌───────────────┐     ┌────────────────┐     ┌──────────────┐     ┌──────────────┐
│  Attacker     │────▶│  Malicious pkg │────▶│  CI/CD build │────▶│  Production  │
│  publishes    │     │  installed as  │     │  runs w/o    │     │  backdoor    │
│  package      │     │  dependency    │     │  validation  │     │  active      │
└───────────────┘     └────────────────┘     └──────────────┘     └──────────────┘
```

### Attack Techniques Covered

| Phase | Technique | MITRE ATT&CK |
|---|---|---|
| Initial Access | Typosquatting / dependency confusion | T1195.002 |
| Execution | `setup.py` / post-install script | T1059.006 |
| Persistence | Scheduled task via package entrypoint | T1053 |
| Defense Evasion | Obfuscated payload, conditional execution | T1027 |
| Command & Control | Outbound HTTPS beacon | T1071.001 |
| Impact | Data exfiltration simulation | T1567 |

---

## 🧪 Lab Environment

The simulation runs entirely inside an **isolated virtual lab**:

- Attacker VM (Kali Linux) — publishes the malicious package
- Private package registry (local PyPI mirror)
- Victim build agent (Ubuntu + GitLab Runner)
- Observability stack (Wazuh + ELK) for detection testing
- Network segmentation via FortiGate virtual appliance

No external networks, real registries, or production systems were ever touched.

---

## 🛠️ Tools & Technologies

| Category | Tools |
|---|---|
| **Attack Simulation** | Python, custom payloads, local PyPI |
| **CI/CD** | GitLab CE, Docker Runner |
| **Detection & SIEM** | Wazuh, ELK Stack, auditd |
| **Supply Chain Controls** | Syft (SBOM), Grype, Trivy, Semgrep |
| **Package Integrity** | Sigstore concepts (Cosign), hash pinning |
| **Network** | FortiGate virtual appliance, tcpdump, Wireshark |

---

## 🛡️ Defensive Controls Validated

This research evaluated the effectiveness of the following controls against the simulated attack:

1. **Software Bill of Materials (SBOM)** — generation and drift detection (Syft)
2. **Dependency Scanning** — known-vulnerability detection (Grype, Trivy)
3. **Static Analysis** — malicious pattern detection (Semgrep custom rules)
4. **Pinned Dependencies** — exact version hashes in lockfiles
5. **Package Signing** — integrity verification at install time
6. **Least-Privilege Runners** — ephemeral, isolated CI/CD executors
7. **Runtime Monitoring** — Wazuh file integrity + process monitoring
8. **Network Egress Controls** — FortiGate outbound rules blocking C2 beacons

Each control's detection rate, false positive rate, and operational cost is documented in `/findings/controls-effectiveness.md`.

---

## 📊 Key Findings

- **Pre-install scripts** remain an underestimated attack vector in many pipelines
- **SBOM + signing** together catch >90% of known supply chain attack variants in this simulation
- Network egress controls alone cannot stop data exfiltration when DNS-based C2 is used
- Wazuh file-integrity monitoring effectively flagged post-install file drops
- **Developer awareness** is the single highest-impact control — no tool replaces hygiene

---

## 📂 Repository Structure

```
supply-chain-attack-simulation/
├── README.md                       # This file
├── lab-setup/
│   ├── docker-compose.yml
│   ├── gitlab-runner-config.toml
│   └── fortigate-policy.md
├── attack/
│   ├── malicious-package/         # Educational payload (sandboxed)
│   └── README.md
├── defense/
│   ├── sbom-generation/
│   ├── semgrep-rules/
│   ├── wazuh-rules/
│   └── network-policies/
├── findings/
│   ├── attack-chain-walkthrough.md
│   ├── controls-effectiveness.md
│   └── recommendations.md
└── references/
    └── sources.md
```

---

## 📚 Aligned Frameworks

- **NIST SSDF** — Secure Software Development Framework (SP 800-218)
- **SLSA** — Supply-chain Levels for Software Artifacts
- **OWASP Software Component Verification Standard (SCVS)**
- **MITRE ATT&CK Enterprise** — supply chain compromise sub-techniques
- **ENISA Threat Landscape for Supply Chain Attacks**

---

## ⚠️ Ethical Disclaimer

> **This research is strictly for defensive and educational purposes.**
> All malicious code is obviously marked, non-destructive, operates only in a local sandboxed environment, and never targets real systems or registries. The goal is to raise awareness about supply chain threats and validate defensive playbooks — **not** to provide weaponisable material.
>
> Do not adapt or deploy these techniques against systems you do not own. The author rejects any use of this material for unauthorised activity.

---

## 🎓 Lessons & Takeaways for Engineering Teams

1. **Treat dependencies as untrusted code** — every `pip install`, `npm install`, or `go get` expands your attack surface
2. **Shift security left** — scan during CI, not after deployment
3. **Pin and verify everything** — hash-based lockfiles + signature verification
4. **Instrument your build agents** — ephemeral, monitored, least-privilege
5. **Prepare incident playbooks** — supply chain attacks require different responses than perimeter breaches

---

## 👤 Author

**Niane Mohamed Youssouf**
Cybersecurity & Network Engineer | MSc Cybersecurity Candidate 2026
📧 muhammedniane@gmail.com
💼 [LinkedIn](https://linkedin.com/in/muhammed-niane)
🐙 [GitHub](https://github.com/Mohamedniane)

---

## 🔗 Related Projects

- [DevSecOps CI/CD Pipeline](https://github.com/Mohamedniane/devsecops-cicd-pipeline) — defensive sibling project
- [CVE-2025-55182 Analysis](https://github.com/Mohamedniane/cve-2025-55182-analysis) — application-layer vulnerability research

---

*"The attacker only has to be right once. The defender has to be right every time — and across every dependency."*
