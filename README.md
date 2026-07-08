# threatintel

Reads a definition of an organization and builds a customized, one-to-three
page threat intelligence report for it in markdown.

## How it works

1. You describe the organization in **`ORGDESCRIPTION.md`** (a user-editable
   template with instructions in each section): company name, region,
   websites, GitHub links, industry, size, products & services, technology
   stack, compliance obligations, and any other useful context.
2. **`generate-report.php`** collects intelligence from:
   - **Reputable security press** — The Hacker News, Krebs on Security,
     BleepingComputer, SANS Internet Storm Center, SecurityWeek (RSS).
   - **Regional government feeds**, selected by the Region section — e.g.
     New Zealand pulls NCSC NZ / CERT NZ advisories; United States pulls
     CISA; Australia pulls ACSC; United Kingdom pulls NCSC UK; Canada and
     Europe are also configured (see `config/config.php`).
   - **CISA Known Exploited Vulnerabilities catalog** — matched against the
     declared technology stack ("patch now" items).
   - **NVD 2.0 API** — recent CVEs keyword-matched to the declared
     technologies.
   - **GitHub** — if the description links an account or repositories, the
     tool analyzes what the organization builds (languages, topics, repo
     descriptions) to sharpen relevance scoring, and pulls open
     **Dependabot alerts** when a token is available.
3. Every news item is scored against the organization's keyword profile, and
   the report separates **up-to-the-minute** items (last 14 days) from
   **recent** ones (last 90 days), adds regional advisories, vulnerability
   watchlists, and a set of prioritized, rule-based recommendations.

The report is written to `reports/ThreatIntel-<Company>-<date>.md` and also
printed to stdout.

## Usage

```bash
# 1. Edit the organization description
$EDITOR ORGDESCRIPTION.md

# 2. Generate the report
php generate-report.php

# Optional flags
php generate-report.php --input path/to/org.md --output out.md --days 60 --skip-nvd
php generate-report.php --help
```

Requirements: PHP 8.1+ with the `curl` and `simplexml` extensions
(both enabled in default distro builds). No Composer dependencies.

### Optional environment variables

| Variable | Effect |
|---|---|
| `GITHUB_TOKEN` / `GH_TOKEN` | Enables Dependabot alert collection (needs `security_events` scope) and raises GitHub API rate limits |
| `NVD_API_KEY` | Raises NVD API rate limits |
| `HTTPS_PROXY`, `CURL_CA_BUNDLE` | Honored for proxied environments |

Feeds that are unreachable are skipped, and every gap is disclosed in the
report's *Sources & Coverage* footer — a partial run still produces a
useful report.

## Testing

```bash
php tests/run-tests.php
```

Fixture-based end-to-end tests cover the markdown parser, feed collection
(RSS + Atom, fallback URLs, failure recording), relevance scoring, KEV
matching, GitHub analysis, and report rendering — no network required.

## Future: database-backed organization profiles

A later version will read the organization description from a database table
instead of a markdown file. The seam already exists:

- All collectors and the report generator depend only on
  `ThreatIntel\Model\OrgProfile`, never on where it came from.
- `OrgProfile::fromArray()` hydrates directly from an associative row.
- `ThreatIntel\Source\DatabaseSource` implements the same
  `OrgProfileSourceInterface` as the markdown source and documents the
  expected `org_profiles` schema; wire a PDO connection into it and select
  it with `php generate-report.php --source database --org-id 1`.
