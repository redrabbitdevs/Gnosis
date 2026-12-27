# Gnosis

Look up indicators of compromise across several enrichment sources at once.

Paste one or many. Gnosis works out what each one is, undoes defanging, asks every source you have a key for, and shows one verdict with the reasons behind it.

## Run it

You need Node.js 22.18 or later.

```bash
npm ci
```

```bash
npm run build
```

```bash
npm start
```

Open http://localhost:8080 and add your keys under **API keys**. CVE lookups work without a key.

Or with Docker:

```bash
docker compose up --build
```

Gnosis only answers on your own computer by default. Before opening it to a network, read [Using it as a team](#using-it-as-a-team).

## Sources

| Source | Covers | Key |
| --- | --- | --- |
| VirusTotal | IP, domain, URL, file hash | Yes |
| ThreatFox, URLhaus, MalwareBazaar, YARAify | IPv4, domain, URL, file hash, imphash, TLSH | One abuse.ch key for all four |
| AbuseIPDB | IP, IP range | Yes |
| Kaspersky OpenTIP, MetaDefender Cloud | IP, domain, URL, file hash | Yes |
| Pulsedive | IP, domain, URL | Yes |
| GreyNoise, CrowdSec | IP | Yes |
| Google Web Risk | URL | Yes |
| Hybrid Analysis, Triage | File hash (existing reports only) | Yes |
| CISA KEV, EPSS | CVE | No |
| VulnCheck KEV | CVE | Yes |
| NVD, GitHub Advisories | CVE, advisory | Optional, faster with one |
| OSV | Package, advisory | No |
| Chainabuse | Wallet | Yes |
| RDAP, RIPEstat | Domain, IP, IP range, ASN | No |
| Shodan InternetDB | IP | No |
| Censys | IP, certificate | Yes |
| IPinfo Lite | IP | Yes |
| urlscan.io, AlienVault OTX | IP, domain, URL (OTX also hash and CVE) | Yes |
| CIRCL hashlookup | File hash | No |
| Have I Been Pwned | Email | Yes, paid |

Sources that need no key are always on. The daily limits filled in for each key are starting points, so check them against your own plan.

Gnosis only looks things up. It never submits a file or URL for scanning.

## What leaves your computer

- Private addresses and internal names are never sent.
- Anything on the **Never look up** list under Settings is never sent. The server checks again right before each request.
- Links that look private, such as password resets, are cut down to their domain unless you choose otherwise. This goes by patterns, so it can miss some.
- For an email address, only the domain is sent, unless you add a Have I Been Pwned key. That source needs the full address.
- Verdicts go to the tools an admin connects, and only from collections someone sends. TLP:RED collections never go.

## Verdicts

| Verdict | When |
| --- | --- |
| Malicious | An exact abuse.ch listing, an OSV or GitHub entry for a malicious or taken-over package, 20 or more VirusTotal scanners, or two unrelated sources that flag it |
| Exploited | A CVE listed in CISA KEV or VulnCheck KEV |
| Suspicious | One source flags it: 5 or more VirusTotal scanners, 50% AbuseIPDB confidence, a host with malware links on URLhaus, 3 MetaDefender scanners or 2 of its lists, a Triage score of 8, or another source's own bad rating. Lesser problems, such as adware, only ever count here |
| No detections | At least one source knows it and none flag it |
| Unknown | No source that answered has a record |
| No verdict | No source judges this type, or none answered |

None of these means "safe".

## Pull from a report

Paste an email or article, or choose a PDF, Word, email, web page or text file. The file is read in your browser and never uploaded; only the indicators you choose are looked up. File names, version numbers and ordinary links are left out, each with the reason. A TLP label in the report carries over to anything you save from it.

## Collections

Saving keeps a full copy of each verdict: the reason, the rule, every source's answer and every VirusTotal scanner. It stays when the lookup is deleted after 90 days. **Check again** asks every source once more, adds a new record next to the old one, and shows what changed.

- **Team verdict** marks an indicator as confirmed malicious or a false positive, with a reason. It never changes the sources' verdict. One set in a TLP:RED lookup or collection is seen and changed only there.
- **Sharing labels** follow [TLP 2.0](https://www.first.org/tlp/) and go into every export.
- **Automatic rechecks** run overnight, every day or week, with the owner's keys. Changes appear at the top of Saved, and can be sent to Slack or Teams. TLP:RED collections are never named in a message.
- **Known-safe warnings** add a caution to public DNS servers, popular sites, cloud and CDN addresses, research scanners and more. The lists come from [MISP](https://github.com/MISP/misp-warninglists) and are copied once a week, so checking against them sends nothing out.
- **Cases.** Choose **Open a case** on a collection to give it a status, a lead, tasks and a timeline. Verdict changes, label changes and team verdicts appear on the timeline by themselves.
- **Verdict rules**, under Settings, set how many sources must agree, how far each is trusted, how long reports count, and exceptions. Try a change on your saved indicators first. Every version is kept. The same page shows how often the rules agree with your team's verdicts.
- **Source health**, under API keys, shows failures, speed, limits, reused answers and old saved answers for each source.
- **Connections** draws how the indicators in a collection hang together: shared addresses, names, certificates and malware names, from the answers already saved. A table lists the same.
- **Export** writes text, CSV, JSON or STIX 2.1, and an incident ticket or executive summary in Markdown. STIX holds only bad indicators and leaves out false positives.
- **Import STIX**, on the Saved page, reads a STIX 2.0 or 2.1 file in your browser and saves what it lists, with its strictest TLP label. Listed is not judged: the indicators have no verdict until you check them.

## Integrations

Admins set these up under **Settings**, then **Integrations**. They need the local version, because a browser cannot call these services.

| | What happens | What it needs |
|---|---|---|
| TAXII 2.1 feed | Read once an hour into a collection, up to 2,000 indicators. Ones the feed takes back get a tag | Address of one collection, and an account if it has one |
| TAXII 2.1 collection | Verdicts are added as STIX indicators | An account that may write |
| Microsoft Sentinel | Verdicts go in through the STIX upload API, which Microsoft still calls a preview | An Entra app with the Microsoft Sentinel Contributor role on the workspace |
| Splunk | Verdicts arrive as `gnosis:indicator` events | An HTTP Event Collector token |
| Elastic | Verdicts are kept as ECS threat indicators | An API key that may write and delete in one index |

Choose **Send** on a collection to send it once or keep it in step. Only malicious, exploited, suspicious and team-confirmed indicators go. Ones on a known-safe list wait until someone confirms them. If an indicator is cleared or removed, or the collection's label becomes too strict, the next send takes it back. Splunk keeps events, so there it arrives as `"action": "withdrawn"` with the `id` of the first event and nothing else. Addresses must use https with a certificate this computer trusts.

**Keys for sending here** let a SIEM or playbook add indicators to one collection, and nothing else:

```bash
curl https://gnosis.example.com/api/ingest -H "Authorization: Bearer $GNOSIS_KEY" -H "Content-Type: application/json" -d '{"title": "Failed logins", "tlp": "TLP:AMBER", "indicators": ["203.0.113.47"]}'
```

It also takes a STIX bundle, or any other JSON alert, and finds the indicators in it. Up to 1,000 at a time and 60 requests a minute. TLP labels are read from fields, tags and text, and the strictest one counts.

A key or feed can do no more than whoever set it up. It stops when they leave, become a viewer, or can no longer change the collection.

## Using it as a team

Gnosis starts without sign-in, for one person on one computer. To share it:

1. Put it behind a web server that adds https, pass the `Host` header through unchanged, and set `GNOSIS_URL` and `GNOSIS_PROXIES`.
2. Open **Team** and create the first account. Everything saved so far becomes yours. Do this before others can reach the address, because whoever creates it is the admin.
3. Invite people. Each link works once, for 7 days.

Admins run the team, members look things up, and viewers read what is shared with them. The server checks this on every request. Lookups are private to the person who ran them; collections are private until shared. TLP:RED can only be shared with named people.

Company sign-in works with any OpenID Connect provider. People connect it through their invite link or their account page, never by matching email addresses.

If the last admin is locked out, stop Gnosis and run `node src/server/reset.ts admin@example.com` to print a new sign-in link.

## Settings

| Variable | Default | What it does |
| --- | --- | --- |
| `PORT` | `8080` | Port to listen on |
| `HOST` | `127.0.0.1` | Address to listen on |
| `GNOSIS_DATA` | `./data` | Where the database and encryption key are kept |
| `GNOSIS_SECRET` | made on first start | 32 bytes in base64 that encrypt your API keys. Set it to keep the key apart from the database |
| `GNOSIS_URL` | | The address people open, such as `https://gnosis.example.com`. Needed behind https |
| `GNOSIS_PROXIES` | `0` | How many web servers stand in front of Gnosis. It then takes people's addresses from `X-Forwarded-For`, to limit wrong passwords per address |
| `GNOSIS_HOSTS` | | Extra host names to accept, separated by commas |

To back up, stop Gnosis and copy the whole data folder. Without `secret.key`, saved API keys cannot be read.

## GitHub Pages version

`npm run build:pages` makes a version without a server. Lookups, collections and settings stay in the visitor's browser. It has no accounts or sharing, sends no messages, and rechecks only while it is open.

To put it online, choose **GitHub Actions** as the source under Settings, Pages, then run the **Pages** workflow by hand. The site is public unless your GitHub plan allows private Pages, but on its own it only recognizes and cleans indicators.

To look things up from it, it needs a helper, because most sources refuse questions that come straight from a browser. The helper is a small Cloudflare Worker that runs in your own account. It keeps no records.

1. In `helper/wrangler.jsonc`, check that `ORIGIN` is your Pages address without the path. In a fork, change it to your own.
2. Put it online:

```bash
npx wrangler deploy --config helper/wrangler.jsonc
```

3. Make an invite code, and keep a copy:

```bash
openssl rand -hex 24
```

4. Store it in the helper. To let in several groups, enter several codes separated by spaces, so you can remove one later. Each code can ask shared keys 500 questions a day. Write `code:2000` to give one a different number:

```bash
npx wrangler secret put INVITE --config helper/wrangler.jsonc
```

5. Optionally add shared keys. The names are `KEY_` and one of `VIRUSTOTAL`, `ABUSEIPDB`, `ABUSECH`, `OPENTIP`, `METADEFENDER`, `GREYNOISE`, `PULSEDIVE`, `CROWDSEC`, `WEBRISK`, `HYBRID`, `TRIAGE`, `VULNCHECK`, `CHAINABUSE`, `OTX`, `URLSCAN`, `CENSYS`, `IPINFO`, `HIBP`, `GITHUB` or `NVD`:

```bash
npx wrangler secret put KEY_VIRUSTOTAL --config helper/wrangler.jsonc
```

6. Send people `https://your-name.github.io/repository/#/connect/<helper address>/<invite code>`. Anyone with this link can use the shared keys.

People can also add their own keys. Those are kept unencrypted in their browser, and pass through the helper with each question.

## Working on it

```bash
npm run dev
```

```bash
npm test
```

`src/core` holds everything both versions share: identification, sources and verdict rules. Each source is one file in `src/core/sources`. `src/server` is the local server, and most of it also runs in the browser for the Pages version. `helper` is the Cloudflare Worker, and `src/web` is the screens.
