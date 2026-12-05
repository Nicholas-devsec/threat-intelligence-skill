# Verdict Rubric and Report Template

## Scoring heuristic (judgment aid, not arithmetic)
Strong (+): exact-indicator listing in a curated abuse feed (ThreatFox, URLhaus, MalwareBazaar) with family; multiple reputable AV engines with consistent family; sandbox shows malicious behavior; urlscan shows credential-harvest kit; DBL phish/malware/botnet.
Moderate (+): GreyNoise malicious classification; XBL listing; recent OTX pulses from reputable authors; AbuseIPDB high score with relevant categories and recent reports; lookalike domain registered days ago hosted on abuse-tolerant ASN.
Weak (+): new domain, odd TLD, open unusual ports, privacy WHOIS, hosting ASN reputation, single generic detection, PBL listing.
Strong (-): known-good hash match (NSRL/vendor), GreyNoise RIOT, established major-service ownership with no listings.
Weak (-): old domain, clean results (only if feeds *would* plausibly have it), mainstream hosting.

## Mapping
| Verdict | Needs |
|---|---|
| Malicious (High) | 2+ independent strong signals, or 1 strong + sandbox/behavioral proof |
| Likely malicious (Medium) | 1 strong + moderate corroboration |
| Suspicious (Low-Med) | Moderate/weak signals only, or context-dependent dual-use |
| Unknown | Little or no data AND the exit gate in `playbook-pivot-engine.md` passed; say what to do next. If the gate was not met, use "Unknown (research incomplete)" |
| Likely benign | Strong (-) or well-established with no listings, but incomplete coverage |
| Benign (High) | Known-good match with trusted provenance |

Conflicting evidence: say so plainly, weight by source quality and recency, and state what would change the verdict.

## Report template
```
Indicator: hxxp://evil[.]example (domain)   Queried: 2026-12-04 UTC
Verdict: LIKELY MALICIOUS - Medium confidence

Evidence
| Source | Result | Date | Weight |
|---|---|---|---|
| URLhaus | 2 malware URLs, last online 2026-11-30, family X | ... | Strong |
| RDAP | Registered 6 days ago, privacy | ... | Weak |
Not queried / no result: VirusTotal (no key), OTX (no key), SURBL (clean)

Reasoning: [2-4 sentences, observed vs. inferred]
Related indicators: [pivots, each with its own mini-verdict]
ATT&CK (if known): T1566.002 ...
Recommended action: block at DNS/proxy; search logs for DNS/HTTP to the domain and resolved IPs in the last 30 days; reset creds if users submitted forms.
Caveats: [coverage gaps, data age, FP risks]
```
For bulk input: give a summary table (indicator, type, verdict, confidence, one-line reason) then details only for the non-benign ones.

## Re-grading rule
If a weak lead names a specific campaign, vendor, and date and you could not verify it, the verdict is capped at *Suspicious (Low)* **only after** the lead-chasing sweep in `playbook-external-research.md` is complete and listed in the report. Otherwise finish the sweep first. When later evidence upgrades a verdict, say so plainly and state what the earlier pass missed.
