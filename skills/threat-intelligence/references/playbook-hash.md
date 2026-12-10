# File Hash Playbook

1. **Type**: MD5/SHA1/SHA256. Prefer SHA256 for lookups and reporting. MD5/SHA1 collisions are theoretically possible; note low confidence if only those are available.
2. **Known-good first**: CIRCL hashlookup (NSRL, vendor packages). A match with trusted source/vendor strongly suggests benign (still check it's not a signed-binary abuse / LOLBin context).
3. **Known-bad**: MalwareBazaar and ThreatFox public pages, then VT/OTX/Hybrid Analysis via search snippets or user-assisted lookup.
4. **Interpret detections** (VT-style):
   - Count AND quality: reputable engines (Microsoft, CrowdStrike, Kaspersky, ESET, Sophos, Symantec, etc.) agreeing on a *family name* is far stronger than many engines with generic names.
   - 1-3 detections with `Generic`/`Heur`/`ML` labels, unsigned small utilities: likely false positive or PUA.
   - 15+ detections with consistent family naming: high confidence.
   - Check first-seen date: a very new sample can have low detection (not yet covered). Re-check later.
   - Check file type, size, signer, packer, and original filename vs. observed names.
5. **Behavior**: sandbox reports (Joe, Hybrid Analysis, Triage, ANY.RUN): process tree, persistence, network contacts, dropped files, mutexes, config extraction. Extract network IOCs and run them through the IP/Domain playbooks.
6. **Relations**: parent (dropper), children (dropped), contacted domains/IPs, ITW URLs, campaign tags.
7. **Not found anywhere**: report as *unknown*. Likely custom/targeted, very new, or benign internal. Suggest the user run it through a public sandbox (Triage, ANY.RUN, Hybrid Analysis) themselves, and paste the report. If a file is uploaded and a code tool exists, do **static-only** checks (hashes, file type, size, entropy, printable strings); never execute it.
8. **Dual-use tools**: PsExec, Mimikatz-like, Rclone, AnyDesk, etc. Verdict depends on context (who ran it, where, when). Say so.

Safety: never execute the sample. You cannot sandbox in chat; sandbox runs are user-performed. Warn that uploading a sample to public services makes it public (hash lookup is safe, upload is not), and that the user shouldn't upload confidential files.
