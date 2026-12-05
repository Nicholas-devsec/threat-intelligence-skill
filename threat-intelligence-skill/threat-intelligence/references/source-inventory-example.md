# Threat Intelligence & OSINT Sources — Vetted List

Every entry below satisfies at least one of these conditions:

1. **It was actually used or cited in the reviewed reports** (Hotfix IOC/MSI,
   ClickFix, 73ed recon, Rezerv DFIR/TI), or
2. **It is free, needs no API key, and can be called programmatically**
   (HTTP, REST, DNS query, or CLI).

The columns show which condition applies, so auth-gated sources are only present
because they were used in the reports.

---

## Threat Intel, Reputation & Enrichment

| Source | Used in reports | Free, no API key | Programmatic | What you would use it for |
|---|---|---|---|---|
| **ThreatFox** | Yes | No — free Auth-Key | Yes — REST API | Look up/submit C2, malware URL, and payload IOCs; pivot on IOC IDs. |
| **AlienVault OTX** | Yes | Free account; API key normally required | Yes — REST API | Community IOC pulses and campaign/malware association. |
| **GreyNoise** | Yes | Free community key | Yes — REST API | Separate internet background noise from targeted activity; classify scanner/business-service IPs. |
| **Shodan InternetDB** | Yes | Yes | Yes — HTTP GET | Unauthenticated host summary: ports, CPEs, hostnames, CVEs. |
| **ThreatMiner** | Yes | Yes | Yes — REST API | Passive DNS, WHOIS, and related-indicator lookups. |
| **urlscan.io** | Yes | Web free; API/search needs free key | Yes — REST API | Inspect web scans, DOM, redirects, resources, and related infrastructure. |
| **Joe Sandbox** | Yes | Public reports viewable; API needs key | Partial — web UI; API with key | Automated dynamic-analysis reports for samples. |
| **MITRE ATT&CK** | Yes | Yes | Yes — STIX/TAXII, GitHub | Map behavior to ATT&CK techniques, tactics, and groups. |

> VirusTotal, URLhaus, MalwareBazaar, and AbuseIPDB were mentioned in the reports
> only as auth-gated feeds that were **not queried**, so they are intentionally
> omitted here.

---

## OSINT & Infrastructure Discovery

| Source | Used in reports | Free, no API key | Programmatic | What you would use it for |
|---|---|---|---|---|
| **crt.sh** | Yes | Yes | Yes — HTTP/JSON | Certificate Transparency search for certificates, subdomains, and infrastructure links. |
| **HackerTarget** | Yes | Yes (rate-limited basic API) | Yes — REST API | Reverse-IP/host search, DNS, and HTTP discovery helpers. |
| **ip-api** | Yes | Yes (non-commercial) | Yes — HTTP JSON | IP geolocation, ASN, and network-owner lookups. |
| **WHOIS** | Yes | Yes | Yes — CLI / TCP 43 | Registrar, creation date, nameservers, and netblock ownership. |
| **RIPE** | Yes | Yes | Yes — REST API / WHOIS | IP allocation, netname, organisation, and country data. |
| **DNS (`dig`)** | Yes | Yes | Yes — CLI / library | Resolve records and trace CNAME/hosting chains. |
| **TLS (`openssl s_client`)** | Yes | Yes | Yes — CLI | Inspect certificates, SANs, issuer, and validity for infrastructure pivots. |
| **Spamhaus ZEN** | Yes | Yes (low volume) | Yes — DNSBL query | Combined IP reputation for spam, exploit, and botnet activity. |
| **Spamhaus DBL** | Yes | Yes (low volume) | Yes — DNSBL query | Domain reputation for malicious/spam domains. |
| **SURBL** | Yes | Yes (low volume) | Yes — DNSBL query | URI/domain reputation for spam and phishing links. |
| **SpamCop** | Yes | Yes (low volume) | Yes — DNSBL query | IP/domain reputation checks. |
| **DroneBL** | Yes | Yes | Yes — DNSBL query | Botnet/abuse-oriented IP reputation. |
| **S5H** | Yes | Yes | Yes — DNSBL query | Snowshoe-spam IP reputation. |
| **Barracuda** | Yes | Yes (rate-limited) | Yes — DNSBL query | IP/domain reputation checks. |
| **Shodan InternetDB** | Yes | Yes | Yes — HTTP GET | Fast host/port/CPE/CVE summary. |
| **GitHub** | Yes | Yes (low rate) | Yes — REST/GraphQL API | Public tooling, PoCs, unpackers, and community tracker feeds. |

---

## Cloud Service Endpoints Used for Discovery

These were used as live services in the Rezerv analysis, not as intel feeds.

| Endpoint / Service | Used in reports | Free, no API key | Programmatic | What you would use it for |
|---|---|---|---|---|
| **M365 tenant realm** (`login.microsoftonline.com`) | Yes | Yes | Yes — HTTPS GET | Validate a tenant ID and retrieve issuer/configuration metadata. |
| **Microsoft Graph** (`graph.microsoft.com`) | Yes | No — OAuth token / abused creds | Yes — REST API | Inspect SharePoint/OneDrive-backed dead-drop channels. |
| **Microsoft Teams auth** (`teams.microsoft.com/api/authsvc`) | Yes | Yes | Yes — HTTPS | Understand anonymous/guest auth flows used for relay abuse. |
| **SharePoint** (`*.sharepoint.com`) | Yes | No — auth for most sites | Yes — HTTPS/REST | Identify abused document libraries and dead-drop sites. |
| **Azure Blob Storage** (`*.blob.core.windows.net`) | Yes | Yes (public containers only) | Yes — HTTPS REST | Detect/enumerate staged payloads and public containers. |

---

## Vendor Research, Blogs & Community References

These were used as citations/research in the reports. Most are web/RSS only, not
public intel APIs.

| Source | Used in reports | Free, no API key | Programmatic | What you would use it for |
|---|---|---|---|---|
| **Malwarebytes** | Yes | Yes | No — blog/RSS | Malware-family and campaign research. |
| **PhishDestroy** | Yes | Yes | No — web only | Phishing/brand-abuse kit tracking. |
| **Broadcom / Symantec** | Yes | Yes | No — blog/RSS | Threat bulletins and protection advisories. |
| **Cisco Talos** | Yes | Yes | No — blog/RSS | Threat research and campaign write-ups. |
| **ReliaQuest** | Yes | Yes | No — blog/RSS | Threat-spotlight and malware behavior research. |
| **FortiGuard / Fortinet** | Yes | Yes | No — blog/RSS | Threat research and advisory context. |
| **SySS** | Yes | Yes | No — blog/RSS | Security research and technique validation. |
| **detection.fyi** | Yes | Yes | No — web/repo | Sigma and threat-hunting rules for detection engineering. |

---

## Local CLI Tooling Used

All free, no key, and scriptable.

| Tool | What you would use it for |
|---|---|
| `dig` | DNS resolution and record tracing. |
| `whois` | Registration and netblock lookups. |
| `openssl s_client` | TLS/certificate inspection. |
| `nmap` | Service and port profiling. |
| `curl` / Python `urllib` | HTTP enumeration and page retrieval. |
| `whatweb` | Technology fingerprinting. |
| `ffuf` | Content and route discovery. |
| PyArmor static unpackers / `pycdc` | Offline artifact and bytecode analysis. |
