# IP Address Playbook

1. **Sanity**: private/reserved? well-known service (DNS resolvers, CDN edge)? If so, stop and explain.
2. **Ownership**: RDAP/ip-api -> ASN, org, country, hosting vs. residential vs. cloud vs. VPN/Tor. Bulletproof/abuse-tolerant ASNs raise priors; big clouds lower them.
3. **Exposure**: InternetDB -> ports, hostnames, CVEs, tags. Note C2-typical ports/services (e.g., unusual HTTP on 8080/8443, Cobalt-like default certs) as *weak* signals only.
4. **Noise vs. targeted**: GreyNoise. `noise: true` = mass scanner (common, low priority); `riot: true` = known benign service. Scanning is not a compromise.
5. **Reputation**: DNSBLs (ZEN XBL listings are meaningful for botnet/exploit; PBL means nothing malicious), AbuseIPDB (read report categories and recency), OTX, ThreatFox, URLhaus, VT.
6. **Reverse DNS and co-hosted domains**: InternetDB hostnames, HackerTarget reverse-IP, passive DNS pages, crt.sh by IP. Many domains on a shared IP = shared hosting; don't inherit.
7. **Time check**: when was the last malicious report? Is the IP dynamic/cloud and likely reassigned since?
8. **Directionality** (if the user has logs): inbound scan/bruteforce vs. outbound connection from an internal host. Outbound to a flagged IP is far more serious than inbound noise.

Strong malicious signals: ThreatFox/URLhaus listing for the exact IP with recent timestamp; multiple independent feeds naming a malware family; known C2 JARM/cert/banner matches.
Benign signals: GreyNoise RIOT, major CDN/cloud IP with no specific listing, security-scanner rDNS.
