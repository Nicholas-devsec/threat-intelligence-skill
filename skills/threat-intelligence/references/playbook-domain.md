# Domain / URL Playbook

1. **Normalize**: defang, get FQDN and registered domain. Is it a legit big brand, shortener, or file-share host? (Judge the path/content, not the host.)
2. **Lookalike check**: typosquat, homoglyph/punycode (`xn--`), brand keyword + hyphen, odd TLD (.top, .xyz, .click, .zip, .mov). Compare to the brand it imitates.
3. **Registration**: RDAP -> creation date (days old?), registrar, privacy, nameservers. Domains < 30 days old used in a phish/malware context are a strong prior; alone, weak.
4. **DNS**: A/AAAA/NS/MX/TXT/CNAME. Resolves to bulletproof host? Fast-flux (many IPs, low TTL)? Dangling CNAME to a cloud service (takeover)? NXDOMAIN may mean takedown or DGA.
5. **Reputation**: Spamhaus DBL, SURBL, URLhaus, ThreatFox, OTX, VT, urlscan search results, Safe Browsing. 
6. **Certificates**: crt.sh -> issuance date vs. registration, wildcard/SAN siblings, bulk-issued cert across many lookalikes (kit infrastructure).
7. **Existing scans**: search urlscan for prior public scans (page title, final URL, redirect chain, form fields for credentials, hosted kit paths). Do **not** visit the site; submit a new urlscan only with user consent (use private visibility).
8. **DGA/entropy**: long random-looking labels, consonant-heavy strings, many sibling domains with same pattern.
9. **Pivot**: resolved IPs, nameservers, cert SANs, registrant artifacts, URL path patterns -> related domains. Evaluate independently.
10. **Email context** (if from phishing): SPF/DKIM/DMARC results, sending IP, Reply-To mismatch, URL redirectors.

Strong malicious signals: DBL phish/malware/botnet codes, URLhaus online/offline-but-malware entry, urlscan showing credential harvesting form on a brand lookalike, ThreatFox C2 hit.
Benign signals: long-established domain, mainstream traffic, consistent legit hosting, no listings, plausible business purpose. Still say "no evidence of malice", not "safe".
