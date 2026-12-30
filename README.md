# IOC Enrichment Pipeline

A Python-based threat intelligence tool that automates investigation of suspicious IPs and file hashes by querying multiple threat intel APIs and generating structured risk reports.

Built as a SOC home lab project to simulate real analyst triage workflows.

---

## Features

- Supports IP addresses and file hashes (MD5, SHA1, SHA256)
- Queries VirusTotal and AbuseIPDB APIs in parallel using ThreadPoolExecutor
- Weighted risk scoring engine (0–100) with severity levels
- JSON report output per IOC with timestamp
- Batch processing via CSV input for multi-IOC triage
- Graceful per-enricher error handling — one API failure does not break the pipeline
- API keys stored securely in `.env` — never hardcoded

---

## Architecture

```
Input (IP or Hash)
        ↓
   detector.py  →  identifies IOC type via regex
        ↓
  ┌─────┴──────┐
  │  parallel  │
  ▼            ▼
virustotal.py  abuseipdb.py
  │            │
  └─────┬──────┘
        ↓
   scorer.py   →  weighted risk score (VT: 60pts, AbuseIPDB: 40pts)
        ↓
  reporter.py  →  JSON report + CSV batch export
```
![Python threat intel pipeline — automates IOC triage via VirusTotal & AbuseIPDB with weighted risk scoring and Splunk SIEM integration.](11.png)
---

## File Structure

```
ioc-enrichment/
├── main.py                  # Entry point — single IOC investigation
├── config.py                # Loads API keys from .env
├── detector.py              # IOC type detection via regex
├── enrichers/
│   ├── __init__.py
│   ├── virustotal.py        # VirusTotal API enricher
│   └── abuseipdb.py         # AbuseIPDB API enricher
├── core/
│   ├── __init__.py
│   ├── scorer.py            # Risk scoring engine
│   └── reporter.py          # JSON + CSV output
├── batch.py                 # Batch CSV processor
├── requirements.txt
├── .env                     # API keys (never committed)
└── .gitignore
```

---

## Setup

### 1. Clone the repo

```bash
git clone https://github.com/zaghamarshad/ioc-enrichment.git
cd ioc-enrichment
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure API keys

Create a `.env` file in the project root:

```
VT_API_KEY=<redacted>
ABUSE_API_KEY=<redacted>
```

Get free API keys from:
- VirusTotal: https://www.virustotal.com
- AbuseIPDB: https://www.abuseipdb.com

---

## Usage

### Single IOC — IP address

```bash
python main.py 185.220.101.45
```

### Single IOC — file hash

```bash
python main.py 44d88612fea8a8f36de82e1278abb02f
```

### Batch processing

```bash
python batch.py iocs.csv
```

CSV must contain a column with header `ioc`. Example:

```
ioc
185.220.101.45
44d88612fea8a8f36de82e1278abb02f
8.8.8.8
```

---

## Sample Output

```json
{
  "ioc": "185.220.101.45",
  "ioc_type": "ip",
  "timestamp": "2025-03-10T14:22:05Z",
  "risk_score": 87,
  "risk_level": "CRITICAL",
  "risk_reasons": [
    "VT flagged by 32/70 engines",
    "AbuseIPDB confidence: 95%",
    "IP is a Tor exit node"
  ],
  "virustotal": {
    "malicious_engines": 32,
    "total_engines": 70,
    "detection_ratio": 0.46,
    "malware_families": ["Mirai", "Hajime"]
  },
  "abuseipdb": {
    "confidence_score": 95,
    "total_reports": 847,
    "country_code": "DE",
    "isp": "Tor Project",
    "is_tor": true
  }
}
```

---

## Risk Scoring

| Score  | Level    | Logic                                      |
|--------|----------|--------------------------------------------|
| 75–100 | CRITICAL | High VT detections + high abuse confidence |
| 50–74  | HIGH     | Moderate detections or high abuse reports  |
| 25–49  | MEDIUM   | Low detections or low confidence score     |
| 0–24   | LOW      | Clean across both sources                  |

Scoring weights:
- VirusTotal detection ratio → up to **60 points**
- AbuseIPDB confidence score → up to **40 points**
- Tor exit node bonus penalty → **+5 points**

### What to do with the score

- CRITICAL or HIGH: check where the IOC was seen in your own logs first, then note the VirusTotal and AbuseIPDB reasons in the ticket before escalating.
- MEDIUM: keep the report, watch for the same IOC again, and check if other hosts talked to it.
- LOW: record the result and close the check, unless the IOC came from a confirmed incident, in which case context matters more than the score.
- A score is a starting point for triage, not proof on its own. A clean result does not clear a host that shows other signs of compromise.

### Tips for batch triage

- Remove duplicate IOCs from the CSV before a run. Free API keys have daily limits, and repeat lookups waste them.
- Run a small batch first and check the reports look right before running a large list.
- Keep the JSON report for each IOC with the ticket or notes for that check, so the score and its reasons can be reviewed later without running the lookup again.

### When one source fails

One failed lookup does not break the run, and the report still holds what the other source returned. Treat a missing source as missing data, not as a clean result: the score was built from fewer points than usual. Note which source failed in the ticket, and run the IOC again later if the score is close to an escalation line or the IOC came from a confirmed incident.

### Reading a hash result

A hash lookup answers a different question from an IP lookup. A hash with many detections points to a known bad file, but a hash with no detections only means the sources have not flagged that exact file. Check where the file came from and which host ran it before closing the check, and keep the hash report with the host details from your own logs.

### Reading an IP result for a shared address

A flagged IP is not always one actor. Cloud hosts, VPN exits, and office NAT addresses are shared by many users at once, so the same address can carry normal traffic and bad traffic in the same hour. Check the exact time window from your own logs, the port and the user agent where you have them, and record the shared address note in the ticket before treating the result as belonging to one host or user.


### Before sharing a report

A JSON or CSV report is safe to attach to a ticket, but check it before sending it wider. The report should hold the IOC, its type, the score and its reasons, and the timestamp. It should not hold API keys, and keys belong only in the local .env file, never in a report or a screenshot of one. If notes added by hand name an internal host or user that the reader does not need, remove that name and keep the host count and the time window instead, so the result can still be checked later.

### Checking how fresh a result is

A score is only as current as the data behind it. Before acting on a result, check when each source last saw or scanned the IOC. An IP flagged months ago may have changed hands since then, and a hash with an old scan date may have newer detections that the cached result does not show. If the underlying data is old and the decision matters, run the lookup again and note both timestamps in the ticket.

### Keep the original IOC with the report

Save the IOC exactly as it was received, before any cleanup or formatting, alongside the report. A trimmed URL, a defanged address written back in full, or a hash copied with a missing character can change what was checked. Keeping the original form makes it possible to confirm later that the lookup matched the alert that started the check.

### Note the context where the IOC was seen

Keep a short note with the report saying where the IOC came from in your own environment: the alert or ticket that raised it, the host and user involved if known, and the direction of the traffic or how the file arrived. The same IOC can be urgent on one host and routine on another, and that context is what lets a later reader judge the score instead of just repeating it.

### When the same IOC appears in two alerts

If the same indicator turns up in a second alert, do not run and file it as a separate case by default. Check the report from the first run, link the two tickets, and note the second host or user in the first report. Run a fresh lookup only when the first result is old or the second sighting changes the picture, such as a different host running the same file. Keeping one report per IOC stops two analysts from reaching two different calls on the same indicator.

### Recording a domain result with care

A domain result needs its own note. Record the full domain as seen, including any subdomain, because a clean parent domain does not clear a subdomain and a flagged subdomain does not prove the parent is bad. Note whether the lookup checked the domain itself or a URL built on it, and keep that detail with the report so the next reader checks the same thing.

### Respecting the API limits on a free key

Free VirusTotal and AbuseIPDB keys allow only a small number of lookups per minute and per day. If a batch run starts returning rate limit errors, stop and let the window reset instead of retrying in a tight loop, because repeated retries use up the same limited quota. Note in the ticket which IOCs were left unchecked when the limit was hit, and finish those first when the quota resets, so a partial batch is not mistaken for a completed one.

### Writing the closing note for a check

When a check is closed, leave a short closing note with the report: the IOC as received, the score and level, which sources were checked, what your own logs showed for the same time window, and the decision taken. That note is what stops the same IOC being run again from scratch on the next shift, and it makes clear whether the check was closed on a clean result, on missing data, or on context that mattered more than the score.

### Checking a URL result separately

A URL built on a flagged domain is not the same check as the domain alone. Record the full URL as seen, note the domain part separately, and check both where the tools allow it. Keep the URL report with the ticket, because a clean domain result does not clear the full path and a flagged path may point to one hosted file rather than the whole site.

### Checking a private or internal address

A private address, such as one in the 10, 172.16 to 172.31, or 192.168 ranges, or a loopback address, will not have a useful public reputation result. Public sources track internet facing addresses, so a low score for an internal address says nothing about the host itself. Record the result as not applicable, check the host in your own logs instead, and note which internal host held the address at that time, since internal addresses are reused.

### Check your own logs before spending the lookup

A public result only matters if the indicator actually touched your own environment. Before running a lookup, confirm in your own logs that the IOC was seen, and note the host, the time window, and the direction of the traffic or how the file arrived. Running lookups for indicators from a forwarded alert with no local sighting spends limited API quota on checks that cannot change any decision, and it fills the ticket with results that belong to someone else's environment.

### When a rerun changes the score

A fresh lookup on the same IOC can return a different score from the first run. That usually means new detections or new reports landed since the first check, not that the first result was wrong. Keep both reports and note both timestamps in the ticket, so the change has a record. If the score moved across an escalation line, say so plainly and act on the newer result. Do not overwrite the old report with the new one: the first result is part of the timeline.

### When a score sits on a line

A score just above or below a level line, such as 74 or 75, is the least certain result in the run. Read the reasons behind it before deciding which side it falls on: a score built on one source because the other failed, or on old data, can move with one new report. Note the exact score, the level line it sits near, and which sources were behind it, and rerun the lookup when the decision depends on that line instead of treating the number as final.

### When the two sources disagree

VirusTotal and AbuseIPDB can disagree on the same IP, with one clean and the other flagged. That is not an error in either source. VirusTotal counts detections tied to the address, while AbuseIPDB counts reports from people who saw abuse from it, so the two measure different things. Read both reasons before deciding. A high abuse confidence with no engine detections still means the address has been reported for real activity, and detections with no abuse reports can point to a file hosted on a shared address. Note which source said what in the ticket, check your own logs for the same window, and escalate on the stronger signal when your own logs confirm the traffic.


### When a lookup returns nothing at all

A lookup that comes back with no record is not a clean result, it is an absence of data. A new domain, a fresh IP, or a hash nobody has submitted yet can all return nothing while still being part of an attack. Record the result as no record found, not as clean, and check your own logs for the IOC before closing the ticket. If your logs show the IOC, escalate on your own sighting and note that the public sources had no record yet, so the next lookup has a reason to run again.

### When the IOC is a shortened link

A short link hides the address it leads to, so scoring the short link alone says nothing about the real destination. Expand the link first and check both the short link and the address it leads to, and record both in the ticket. If the destination changes between checks, note the change and treat the newer destination as the one that matters.

### When the same hash arrives under a different name

A file hash names the file itself, not the name it was saved under. If the same hash turns up with a different filename, it is the same file seen again, not a new one. Check the report from the first run before running a fresh lookup, and note both filenames in the ticket so the second sighting links back to the first. A renamed file does not need a new score unless the first result is old or the new sighting changes the picture, such as the file running on a different host. If the hash is the same but the file behaves differently, say so in the ticket, because a matching hash with different behaviour is worth a closer look.

### When an IOC is copied from a screenshot

An IOC copied by eye from a screenshot can carry a typing error, and one wrong character in a hash or domain checks a different indicator. Compare the typed value against the screenshot character by character before running it, and ask for the text version when you can. If the result comes back with no record, check the copy first before treating the indicator as unknown.

### When a domain is newly registered

A domain registered in the last few weeks has little history for reputation sources to judge, so a clean or empty result means less than it would for an old domain. Note the registration date in the ticket when a source reports it, and weigh a new domain seen in a suspicious alert more carefully than the score alone suggests. A new domain is not proof of harm on its own, since legitimate services launch new domains too, so record the age as context next to the score rather than as a verdict.

### When the IOC arrived in an email

An email address on its own is not one of the types this tool checks, so do not score the address and call the message checked. Take the sending IP and the domain from the message headers, and check those instead, along with any link domain or attachment hash from the message. Keep the full headers with the report, because the display name and the visible From line can be spoofed, and the headers are what show where the message actually came from.

### Record times with their time zone

Write the alert time, the lookup time, and any first seen or last seen time from a source with the time zone attached, or convert them all to UTC before putting them in the ticket. Sources often report in UTC while a local log shows local time, and a gap of a few hours from that mismatch can make a fresh sighting look old, or an old one look fresh. One stated time zone for every time in the report keeps the order of events clear for whoever reads it next.

### When an IOC arrives defanged

Indicators shared in tickets and reports are often defanged, such as hxxp in place of http or a dot written as [.]. Keep the defanged form in the ticket exactly as received, then refang a copy for the lookup and check each changed character before running it. Do not open the refanged link to test it. Note in the report that the original was defanged, so a later reader can match the result back to the shared indicator.

### Record the port and protocol with an IP result

An IP score says something about the address, not about the service your host talked to. Record the destination port, the protocol, and the direction of the traffic from the alert next to the score. The same address reached on a common web port reads differently from the same address reached on an unusual port, and the port is what tells the next analyst which service to check in the logs. If the alert does not carry the port, say so in the ticket instead of leaving the reader to assume it was checked.
---

## IOC Types Supported

| Type    | VirusTotal | AbuseIPDB |
|---------|------------|-----------|
| IP      | Yes        | Yes       |
| MD5     | Yes        | Skipped   |
| SHA1    | Yes        | Skipped   |
| SHA256  | Yes        | Skipped   |

AbuseIPDB only supports IP addresses. Hash lookups route to VirusTotal only and are scored accordingly.

---

## Technologies

Python · VirusTotal API · AbuseIPDB API · REST APIs · Threat Intelligence · IOC Analysis · SIEM Integration · Security Automation

---

## Future Improvements

- Splunk HEC integration to forward enriched IOC data into a SIEM dashboard
- Add Shodan enrichment for open port and CVE data
- MITRE ATT&CK technique mapping based on malware families detected
- Web dashboard for visualizing batch report results
- SQLite local caching to avoid redundant API calls on repeated IOCs

---

## Author

**Zagham Arshad**
- LinkedIn: https://linkedin.com/in/zaghamarshad
- GitHub: https://github.com/zaghamarshad

### Sorting a batch by score

After a batch run, read the reports from the highest score down, not in the order the IOCs sat in the CSV. Check the CRITICAL and HIGH reports against your own logs first, then work through the rest. Keep the original CSV with the reports, so a reader can still see which indicators were checked together and none is lost between the input list and the sorted review.
