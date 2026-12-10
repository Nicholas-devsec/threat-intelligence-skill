---
name: threat-intelligence
description: "Structured methodology for deciding whether a domain, IP address, or file hash (MD5/SHA1/SHA256) is malicious. Use when a user asks 'is this malicious/safe/suspicious', wants an IOC checked, enriched, triaged, or pivoted on, or pastes indicators from an alert, phishing email, or log. Works in any AI assistant or coding agent using web search, page fetch, and user-assisted lookups; no API keys needed. Covers source selection, corroboration rules, deep external research, verdict scoring, and reporting."
---

# Threat Intelligence: Is This Indicator Malicious?

Goal: give the user an **evidence-backed verdict with a confidence level**, not a single vendor score.

## Capability model

This skill is host-neutral: it names capabilities, not products or tool names. Map each one to whatever your host provides. Assume only:
- **Web search** (the main workhorse) and **web page fetch** (public GET URLs; may fail on JS-heavy, login-walled, or bot-blocked pages).
- Optionally a **code/analysis tool** (usually no internet): good for parsing pasted data, defanging, hash-type detection, entropy/string checks on uploaded files. Never to execute samples.
- **User paste/upload**: the user can run things for you and paste results.

If your host has no web search or page fetch, say so and rely on user-assisted lookups. Never substitute training-data recall for a lookup.

Do not rely on API keys or secret storage, submitting scans, or running a sandbox. Even if your host has a shell (coding agents often do), never point `dig`, `whois`, `nmap`, `openssl`, `curl`, or any other network tool at the indicator: that touches it (principle 5). A shell may only GET the third-party sources in `references/sources.md` and parse data locally. Never ask the user to paste API keys or credentials into the chat.

Every step below must be done with those means. When a source can't be reached, **you must work down this fallback ladder; one refusal never ends the attempt.** Say which rung you used:
1. Fetch the source's public API/page directly.
2. **Same-source alternates:** the source's regular human-facing page (e.g. `https://urlscan.io/domain/{d}`, `https://urlscan.io/ip/{ip}`, individual `/result/{uuid}/` pages), its other URL forms, and any mirror.
3. Web-search `site:<source> "<indicator>"` and read the snippet/cached page.
4. **User-assisted:** give the user the exact URL or command to run themselves, and ask them to paste the output (see `references/sources.md`, "User-assisted lookups").
5. Record the source as **not queried**.

**A refusal is not a result.** A tool refusal (robots.txt rules, bot-block, 403/429, captcha, JS-wall, timeout, "cannot fetch") on the primary fetch is a signal to **go to the next rung immediately, not to stop or report the source as unreachable.** (Example failure: the fetch tool refused urlscan's API URL because of robots rules, the agent reported urlscan "not reachable" without trying the normal domain page or `site:urlscan.io` search, and both worked.) A source may be marked unreachable / not queried **only after rungs 1-3 have each been tried and refused**, and the report must list what was tried per rung (e.g. "urlscan: API refused (robots); /domain page refused; site: search returned nothing -> user-assisted URL given"). Never write "not reachable", "blocked", or "unavailable" for a source based on rung 1 alone.

## Core principles

1. **No single source decides.** One detection is a lead; independent corroboration is a finding.
2. **Absence of evidence is not safety.** "Not found" means *unknown*, never *clean*.
3. **Context beats reputation.** Shared hosting, CDNs, cloud IPs, scanners, and sinkholes all produce misleading hits. Ask what the indicator *did*, where it was seen, and when.
4. **Indicators age.** IPs and domains get reassigned; check first-seen/last-seen dates.
5. **Never touch the indicator.** Do not fetch, browse to, or probe the suspect domain/IP/URL, and never open links to it from untrusted posts. Fetching tips off the actor, can trigger malware delivery or logging of your fetcher, and is out of scope for this skill. Use only third-party sources that *describe* the indicator. If a live look would help (e.g., victim-gated TDS, phishing kit), tell the user and suggest a public sandbox (urlscan private scan, ANY.RUN, Triage) that **they** run, then analyze the report they paste back.
6. **Label every claim**: *observed* (source says so), *inferred* (you reasoned), *unknown*.
7. **Don't leak sensitive data.** Query only the indicator. Never send internal hostnames, user data, or private files to third-party services; uploading a sample to VirusTotal makes it public. Ask first.

## Workflow

### Step 0 - Intake and normalize
- Identify type: IPv4/IPv6, domain/FQDN/URL, or hash (32 hex = MD5, 40 = SHA1, 64 = SHA256).
- **Defang/refang**: `hxxp://`, `evil[.]com` -> `evil.com`. Report defanged in output.
- Strip URL to host + path; for domains also note the registered (eTLD+1) domain.
- Reject/flag: private ranges (RFC1918, 127/8, 169.254/16, CGNAT 100.64/10), reserved TLDs, and well-known infrastructure (8.8.8.8, 1.1.1.1, microsoft.com). These are almost never "the malicious thing".
- Ask for context if missing (one question max): where did it come from, and what is the user's goal (block, investigate, or just curious)?

### Step 1 - Baseline triage with fetchable sources
Fetch the keyless sources for the indicator type from `references/sources.md` (marked "Fetch"): ownership/ASN, DNS, certificates, passive exposure, known-good lookups, public IOC databases. Run independent fetches in parallel. This gives a fast baseline.

### Step 2 - Type-specific playbook
Read the one that applies:
- IP: `references/playbook-ip.md`
- Domain/URL: `references/playbook-domain.md`
- Hash: `references/playbook-hash.md`

### Step 3 - Corroborate and pivot
- Need **2+ independent sources** (different operators, not mirrors of the same feed) before a "malicious" verdict.
- Pivot to related indicators (resolved IPs, sibling domains on same cert/IP, contacted hosts for a hash). Evaluate pivots with the same rigor; don't inherit maliciousness by adjacency alone.
- For sources that need a login or key (VirusTotal, AbuseIPDB, GreyNoise, OTX), try their public pages or search snippets first; if that fails, offer the user-assisted lookup. Otherwise note them as not queried.

### Step 4 - Deep external research (final investigation step)
Go beyond training data and the structured feeds: act as an analyst searching the open web for posts, articles, and discussions that mention the IOC. Follow `references/playbook-external-research.md`.
- **Drive every search from `references/playbook-pivot-engine.md`.** Build a pivot ledger from Steps 0-3 results (ASN/hoster, tenant name, path/filename, urlscan tags, pulse titles, family/campaign nouns, siblings), write a hypothesis for each query, and feed each round's new facts into the next. Shared-platform hosts (Azure Blob, S3, R2, SharePoint, pages.dev...) are searched by tenant name, path, and filename, not just the full hostname. Include partially defanged forms (`windows[.]net`).
- **Exit gate:** "Unknown" or "no public mentions" is not allowed until the gate in the pivot engine passes (8+ hypothesis-driven queries across 3+ sources, defanged and partly-defanged forms, vendor fetch-and-grep, weak leads resolved, snowball round). Otherwise report "Unknown (research incomplete)".
- **Start with TweetFeed** (`references/sources.md`, "TweetFeed details") for structured X/Twitter IOC reports via plain GET.
- **Core platforms:** Reddit, X/Twitter, LinkedIn. **Plus** multiple general search engines (Google, Bing, DuckDuckGo, Yandex), code/paste sites, vendor blogs, and web archives.
- Search the indicator in every useful form (raw, defanged, partial, with pivots), not just once.
- Use the available web search and fetch tools (browser tools if the user has enabled them). Record what was searched even if it returned nothing.
- **Chase every lead to a primary source** (an OTX pulse title, a TweetFeed summary, a neighbouring page): drill into the pulse, rephrase searches, fetch the vendor's page and grep the raw HTML for the indicator in all forms. A search miss is an index gap, not absence. See "Lead-chasing and fetch-and-grep" in `playbook-external-research.md`. Run at least 8 searches before concluding nothing exists.
- Never visit the IOC itself; only read third-party pages that mention it.
- Fold findings into the evidence table as a separate tier (Step 5 weighs them). Do not skip this step because the feeds already gave an answer: it can confirm, contradict, or add campaign context.

### Step 5 - Verdict
Use `references/verdict-and-reporting.md` for the scoring rubric and output template. Verdicts:
**Malicious / Likely malicious / Suspicious / Unknown (insufficient data) / Likely benign / Benign (known-good)**, each with High/Medium/Low confidence.

### Step 6 - Recommend action
Tie advice to the verdict and the user's goal (block, hunt, monitor, ignore). Offer hunting pivots (what to search logs for) and map behavior to MITRE ATT&CK when known.

## Common false-positive traps
- CDN/cloud/shared hosting IPs (Cloudflare, AWS, Azure, Akamai, Fastly): one tenant's badness taints the IP.
- Security vendor/scanner IPs (GreyNoise "benign", Shodan, Censys, university scanners) flagged by abuse reports.
- Free dynamic DNS, URL shorteners, and file-sharing hosts: the *service* is legit, the *content* may not be.
- Sinkholed domains: resolve to researcher IPs; hits mean "was malicious", not "is infrastructure now".
- Hashes of legitimate admin tools (PsExec, AdFind, Rclone, Cobalt-like pentest tools) are "dual use", not necessarily malware. Judge by context.
- Generic heuristic names (`Gen:Variant`, `Trojan.Generic`) from only 1-3 low-tier engines.
- Newly registered domain alone is a weak signal; combine with other evidence.

## Output rules
- Lead with the verdict and confidence, then the evidence table, then reasoning, then recommended action.
- Include a "External research" section: the pivot ledger (hypothesis -> query -> result), the exit-gate result, queries run, platforms covered, relevant hits (with link, author, date, and whether primary or repost), and platforms that were inaccessible.
- Cite each source with what it returned and its timestamp.
- List sources that were **not** queried or returned nothing.
- Keep it short for a simple lookup; expand only when the evidence is mixed.
