<?php

namespace ThreatIntel\Report;

use ThreatIntel\Intel\NewsItem;
use ThreatIntel\Model\OrgProfile;

/**
 * Renders the collected intelligence into a one-to-three page markdown
 * report. Section item counts are capped so the output stays in that range
 * even when the feeds are busy.
 */
class ReportGenerator
{
    private const MAX_TARGETED_CURRENT = 7;
    private const MAX_TARGETED_RECENT  = 7;
    private const MAX_LANDSCAPE        = 5;
    private const MAX_REGIONAL         = 6;
    private const MAX_KEV_MATCHED      = 8;
    private const MAX_KEV_RECENT       = 6;
    private const MAX_NVD              = 8;
    private const MAX_DEPENDABOT       = 10;

    /**
     * @param NewsItem[] $news        scored news items, newest first
     * @param array      $kev         output of KevCollector::collect()
     * @param array      $nvd         output of NvdCollector::collect()
     * @param array      $github      output of GitHubCollector::collect()
     * @param string[]   $coverageNotes feeds/sources that failed or were skipped
     */
    public function generate(
        OrgProfile $profile,
        array $news,
        array $kev,
        array $nvd,
        array $github,
        string $regionLabel,
        string $regionNote,
        array $coverageNotes,
        string $originDescription,
        int $now,
        int $currentWindowDays,
        int $lookbackDays,
    ): string {
        $currentCutoff = $now - $currentWindowDays * 86400;

        $targeted        = array_values(array_filter($news, fn(NewsItem $i) => $i->score > 0 && !$i->regional));
        $targetedCurrent = array_values(array_filter($targeted, fn(NewsItem $i) => $i->timestamp >= $currentCutoff));
        $targetedRecent  = array_values(array_filter($targeted, fn(NewsItem $i) => $i->timestamp < $currentCutoff));
        $regional        = array_values(array_filter($news, fn(NewsItem $i) => $i->regional));
        $landscape       = array_values(array_filter(
            $news,
            fn(NewsItem $i) => $i->score === 0 && !$i->regional && $i->timestamp >= $currentCutoff
        ));

        usort($targetedCurrent, fn(NewsItem $a, NewsItem $b) => [$b->score, $b->timestamp] <=> [$a->score, $a->timestamp]);
        usort($targetedRecent, fn(NewsItem $a, NewsItem $b) => [$b->score, $b->timestamp] <=> [$a->score, $a->timestamp]);

        $section = 0;
        $h = function (string $title) use (&$section): string {
            $section++;
            return "## {$section}. {$title}";
        };

        $md = [];
        $md[] = '# Threat Intelligence Report — ' . $profile->name;
        $md[] = '';
        $md[] = sprintf(
            '**Prepared:** %s &nbsp;|&nbsp; **Region:** %s &nbsp;|&nbsp; **Coverage window:** last %d days (current = last %d days) &nbsp;|&nbsp; **Handling:** TLP:AMBER',
            gmdate('j F Y H:i \U\T\C', $now),
            $regionLabel !== '' ? $regionLabel : ($profile->region ?: 'Not specified'),
            $lookbackDays,
            $currentWindowDays
        );
        $md[] = '';

        $md[] = $h('Executive Summary');
        $md[] = '';
        $md[] = $this->executiveSummary($profile, $targetedCurrent, $targetedRecent, $kev, $nvd, $github, $regionLabel);
        $md[] = '';

        $md[] = $h('Organization Profile');
        $md[] = '';
        $md[] = $this->profileSection($profile, $github);
        $md[] = '';

        $md[] = $h(sprintf('Current Threats Relevant to %s (last %d days)', $profile->name, $currentWindowDays));
        $md[] = '';
        if ($targetedCurrent === []) {
            $md[] = '_No current reporting matched this organization\'s specific profile. '
                  . 'See the general landscape below and the vulnerability sections that follow._';
        } else {
            foreach (array_slice($targetedCurrent, 0, self::MAX_TARGETED_CURRENT) as $item) {
                $md[] = $this->newsBullet($item, $now, true);
            }
        }
        $md[] = '';

        $md[] = $h(sprintf('Recent Relevant Activity (%d–%d days)', $currentWindowDays, $lookbackDays));
        $md[] = '';
        if ($targetedRecent === []) {
            $md[] = '_No older reporting in the window matched this organization\'s profile._';
        } else {
            foreach (array_slice($targetedRecent, 0, self::MAX_TARGETED_RECENT) as $item) {
                $md[] = $this->newsBullet($item, $now, true);
            }
        }
        $md[] = '';

        if ($regionLabel !== '' || $regional !== []) {
            $md[] = $h('Regional Advisories — ' . ($regionLabel ?: $profile->region));
            $md[] = '';
            if ($regionNote !== '') {
                $md[] = $regionNote;
                $md[] = '';
            }
            if ($regional === []) {
                $md[] = '_No items retrieved from regional government feeds during this run._';
            } else {
                usort($regional, fn(NewsItem $a, NewsItem $b) => [$b->score, $b->timestamp] <=> [$a->score, $a->timestamp]);
                foreach (array_slice($regional, 0, self::MAX_REGIONAL) as $item) {
                    $md[] = $this->newsBullet($item, $now, $item->score > 0);
                }
            }
            $md[] = '';
        }

        $md[] = $h('Actively Exploited Vulnerabilities (CISA KEV)');
        $md[] = '';
        $matchedKev = array_slice($kev['matched'] ?? [], 0, self::MAX_KEV_MATCHED);
        $recentKev  = array_slice($kev['recent'] ?? [], 0, self::MAX_KEV_RECENT);
        if ($matchedKev !== []) {
            $md[] = '**Matches against the declared technology stack — treat as patch-now priorities:**';
            $md[] = '';
            foreach ($matchedKev as $entry) {
                $md[] = sprintf(
                    '- **%s** — %s %s: %s (added %s%s; matched stack term “%s”)',
                    $entry['cve'],
                    $entry['vendor'],
                    $entry['product'],
                    $entry['name'],
                    $entry['added'],
                    strcasecmp($entry['ransomware'], 'known') === 0 ? '; **used in ransomware campaigns**' : '',
                    $entry['matched_term'] ?? ''
                );
            }
            $md[] = '';
        } else {
            $md[] = '_No KEV entries currently match the declared technology stack._';
            $md[] = '';
        }
        if ($recentKev !== []) {
            $md[] = '**Newest KEV additions (exploitation observed in the wild, general):**';
            $md[] = '';
            foreach ($recentKev as $entry) {
                $md[] = sprintf(
                    '- %s — %s %s (added %s)',
                    $entry['cve'],
                    $entry['vendor'],
                    $entry['product'],
                    $entry['added']
                );
            }
            $md[] = '';
        }

        if ($nvd !== []) {
            $md[] = $h('Vulnerability Watch — Declared Technologies (NVD)');
            $md[] = '';
            foreach (array_slice($nvd, 0, self::MAX_NVD) as $cve) {
                $md[] = sprintf(
                    '- **%s**%s (published %s, keyword “%s”): %s',
                    $cve['cve'],
                    $cve['score'] !== '' ? sprintf(' — CVSS %s %s', $cve['score'], $cve['severity']) : '',
                    $cve['published'],
                    $cve['keyword'],
                    $cve['summary']
                );
            }
            $md[] = '';
        }

        $githubBody = (($github['accounts'] ?? []) !== [] || ($github['repos'] ?? []) !== [])
            ? $this->githubSection($github)
            : '';
        if ($githubBody !== '') {
            $md[] = $h('Software Development & Supply Chain (GitHub)');
            $md[] = '';
            $md[] = $githubBody;
            $md[] = '';
        }

        if ($landscape !== []) {
            $md[] = $h('General Threat Landscape (context)');
            $md[] = '';
            foreach (array_slice($landscape, 0, self::MAX_LANDSCAPE) as $item) {
                $md[] = $this->newsBullet($item, $now, false);
            }
            $md[] = '';
        }

        $md[] = $h('Assessment & Recommended Actions');
        $md[] = '';
        foreach ($this->recommendations($profile, $targetedCurrent, $kev, $nvd, $github, $regionLabel) as $i => $rec) {
            $md[] = sprintf('%d. %s', $i + 1, $rec);
        }
        $md[] = '';

        $md[] = '---';
        $md[] = '';
        $md[] = '### Sources & Coverage';
        $md[] = '';
        $md[] = '- Organization profile source: ' . $originDescription;
        $md[] = '- News/advisories: The Hacker News, Krebs on Security, BleepingComputer, '
              . 'SANS ISC, SecurityWeek' . ($regionLabel !== '' ? ', plus regional government feeds for ' . $regionLabel : '') . '.';
        $md[] = '- Vulnerability data: CISA Known Exploited Vulnerabilities catalog'
              . ($nvd !== [] ? ', NVD 2.0 API' : '')
              . ((($github['dependabot_available'] ?? false)) ? ', GitHub Dependabot alerts' : '') . '.';
        if ($coverageNotes !== []) {
            $md[] = '- Coverage gaps this run: ' . implode(' ', array_map(fn(string $n) => rtrim($n, '.') . '.', $coverageNotes));
        }
        $md[] = '- Automated collection: verify details against the linked primary sources before acting.';
        $md[] = '';

        return implode("\n", $md);
    }

    private function executiveSummary(
        OrgProfile $profile,
        array $targetedCurrent,
        array $targetedRecent,
        array $kev,
        array $nvd,
        array $github,
        string $regionLabel,
    ): string {
        $sentences = [];

        $desc = [];
        if ($profile->industry !== '') {
            $desc[] = mb_strtolower(trim(preg_split('/\R/', $profile->industry)[0] ?? ''));
        }
        if ($regionLabel !== '') {
            $desc[] = 'operating in ' . $regionLabel;
        }
        $sentences[] = sprintf(
            '%s is a %s organization%s.',
            $profile->name,
            $desc !== [] ? implode(' ', array_slice($desc, 0, 1)) : 'technology-using',
            $regionLabel !== '' ? ' based in ' . $regionLabel : ''
        );

        $kevMatched = count($kev['matched'] ?? []);
        $depCount   = count($github['dependabot'] ?? []);

        if ($kevMatched > 0) {
            $top = ($kev['matched'] ?? [[]])[0];
            $sentences[] = sprintf(
                '**Highest priority:** %d vulnerabilit%s in CISA\'s Known Exploited Vulnerabilities catalog match the declared technology stack (e.g. %s affecting %s %s) — these are being exploited in the wild and should be patched or mitigated immediately.',
                $kevMatched,
                $kevMatched === 1 ? 'y' : 'ies',
                $top['cve'] ?? '',
                $top['vendor'] ?? '',
                $top['product'] ?? ''
            );
        }

        if ($targetedCurrent !== []) {
            $topics = [];
            foreach (array_slice($targetedCurrent, 0, 3) as $item) {
                $topics = array_merge($topics, array_slice($item->matchedKeywords, 0, 2));
            }
            $topics = array_slice(array_unique($topics), 0, 4);
            $sentences[] = sprintf(
                'In the current window, %d news item%s directly intersect%s this organization\'s profile (keywords: %s).',
                count($targetedCurrent),
                count($targetedCurrent) === 1 ? '' : 's',
                count($targetedCurrent) === 1 ? 's' : '',
                implode(', ', $topics)
            );
        } elseif ($targetedRecent !== []) {
            $sentences[] = sprintf(
                'No current-window reporting matched the profile directly, but %d item%s in the last 3 months did — see section 4.',
                count($targetedRecent),
                count($targetedRecent) === 1 ? '' : 's'
            );
        } else {
            $sentences[] = 'No collected reporting matched the organization\'s profile directly this run; '
                . 'the general landscape and vulnerability data below still warrant review.';
        }

        if ($depCount > 0) {
            $critHigh = count(array_filter(
                $github['dependabot'],
                fn(array $a) => in_array($a['severity'], ['critical', 'high'], true)
            ));
            $sentences[] = sprintf(
                'GitHub Dependabot reports %d open dependency alert%s across the organization\'s repositories%s.',
                $depCount,
                $depCount === 1 ? '' : 's',
                $critHigh > 0 ? sprintf(' — %d critical/high', $critHigh) : ''
            );
        }

        if ($nvd !== []) {
            $sentences[] = sprintf(
                '%d recently published CVEs reference the declared technologies and are listed in the vulnerability watch.',
                count($nvd)
            );
        }

        return implode(' ', $sentences);
    }

    private function profileSection(OrgProfile $profile, array $github): string
    {
        $rows = [];
        $rows[] = ['Company', $profile->name];
        $rows[] = ['Region', $profile->region ?: '—'];
        if ($profile->industry !== '') {
            $rows[] = ['Industry', $this->oneLine($profile->industry)];
        }
        if ($profile->size !== '') {
            $rows[] = ['Size', $this->oneLine($profile->size)];
        }
        if ($profile->websites !== []) {
            $rows[] = ['Websites', implode(', ', $profile->websites)];
        }
        if ($profile->githubLinks !== []) {
            $rows[] = ['GitHub', implode(', ', $profile->githubLinks)];
        }
        if ($profile->technologies !== []) {
            $rows[] = ['Declared technologies', implode('; ', $profile->technologies)];
        }
        if (($github['languages'] ?? []) !== []) {
            $langs = [];
            foreach (array_slice($github['languages'], 0, 6, true) as $lang => $count) {
                $langs[] = sprintf('%s (%d repo%s)', $lang, $count, $count === 1 ? '' : 's');
            }
            $rows[] = ['Observed on GitHub', implode(', ', $langs)];
        }
        if ($profile->compliance !== '') {
            $rows[] = ['Compliance', $this->oneLine($profile->compliance)];
        }

        $out = "| | |\n|---|---|\n";
        foreach ($rows as [$k, $v]) {
            $out .= sprintf("| **%s** | %s |\n", $k, str_replace('|', '\\|', $v));
        }

        if ($profile->productsServices !== '') {
            $out .= "\n**Products & services:** " . $this->oneLine($profile->productsServices, 400);
        }
        if ($profile->additionalContext !== '') {
            $out .= "\n\n**Additional context:** " . $this->oneLine($profile->additionalContext, 400);
        }

        return rtrim($out);
    }

    private function githubSection(array $github): string
    {
        $out = [];

        if (($github['repos'] ?? []) !== []) {
            $out[] = sprintf(
                'Analyzed %d repositor%s under: %s.',
                count($github['repos']),
                count($github['repos']) === 1 ? 'y' : 'ies',
                implode(', ', $github['accounts'] !== [] ? $github['accounts'] : array_column($github['repos'], 'full_name'))
            );
            $out[] = '';
            foreach (array_slice($github['repos'], 0, 8) as $repo) {
                $bits = array_filter([
                    $repo['language'] !== '' ? $repo['language'] : null,
                    $repo['topics'] !== [] ? 'topics: ' . implode(', ', array_slice($repo['topics'], 0, 4)) : null,
                    $repo['pushed_at'] !== '' ? 'last push ' . $repo['pushed_at'] : null,
                ]);
                $out[] = sprintf(
                    '- **%s** — %s%s',
                    $repo['full_name'],
                    $repo['description'] !== '' ? $this->oneLine($repo['description'], 120) . ' ' : '',
                    $bits !== [] ? '(' . implode('; ', $bits) . ')' : ''
                );
            }
            $out[] = '';
        }

        if (($github['dependabot'] ?? []) !== []) {
            $out[] = '**Open Dependabot alerts (dependency vulnerabilities in the org\'s own code):**';
            $out[] = '';
            foreach (array_slice($github['dependabot'], 0, self::MAX_DEPENDABOT) as $alert) {
                $out[] = sprintf(
                    '- [%s] **%s** in `%s` (%s)%s — %s',
                    strtoupper($alert['severity']),
                    $alert['cve'] !== '' ? $alert['cve'] : 'GHSA',
                    $alert['package'],
                    $alert['repo'],
                    $alert['url'] !== '' ? ' — ' . $alert['url'] : '',
                    $this->oneLine($alert['summary'], 120)
                );
            }
            $remaining = count($github['dependabot']) - self::MAX_DEPENDABOT;
            if ($remaining > 0) {
                $out[] = sprintf('- …and %d more (see the repositories\' Security tabs).', $remaining);
            }
            $out[] = '';
        }

        foreach ($github['notes'] ?? [] as $note) {
            $out[] = '_' . $note . '_';
        }

        return rtrim(implode("\n", $out));
    }

    /** @return string[] */
    private function recommendations(
        OrgProfile $profile,
        array $targetedCurrent,
        array $kev,
        array $nvd,
        array $github,
        string $regionLabel,
    ): array {
        $recs = [];

        if (($kev['matched'] ?? []) !== []) {
            $cves = implode(', ', array_slice(array_column($kev['matched'], 'cve'), 0, 5));
            $recs[] = "**Patch immediately:** the KEV-listed vulnerabilities matching your stack ({$cves}) are under active exploitation. "
                    . 'Confirm affected versions, apply vendor fixes or mitigations, and check logs for prior compromise.';
        }

        if (($github['dependabot'] ?? []) !== []) {
            $recs[] = '**Remediate dependency alerts:** triage the open Dependabot findings (critical/high first), '
                    . 'and enable Dependabot security updates so fix PRs are raised automatically.';
        } elseif (($github['accounts'] ?? []) !== [] || ($github['repos'] ?? []) !== []) {
            $recs[] = '**Enable dependency scanning:** turn on Dependabot alerts/updates and secret scanning for the '
                    . 'GitHub repositories identified above, and add SCA to CI so vulnerable dependencies are caught before release.';
        }

        if ($targetedCurrent !== []) {
            $recs[] = '**Review the current-window items in section 3** against your environment — each lists the profile '
                    . 'keywords it matched, which tells you which system or supplier to check.';
        }

        if ($nvd !== []) {
            $recs[] = '**Track the vulnerability watch:** the NVD items in section 7 reference your declared technologies; '
                    . 'verify whether your deployed versions are affected and fold them into your patch cycle.';
        }

        $techBlob = mb_strtolower(implode(' ', $profile->technologies));
        if (preg_match('/\b(aws|azure|gcp|google cloud|cloud)\b/', $techBlob)) {
            $recs[] = '**Cloud posture:** enforce MFA on cloud consoles, rotate long-lived access keys, and review '
                    . 'identity/permission sprawl — credential abuse against cloud tenants features heavily in current reporting.';
        }
        if (preg_match('/\b(vpn|fortinet|citrix|ivanti|palo alto|cisco|firewall|gateway)\b/', $techBlob)) {
            $recs[] = '**Edge devices:** VPNs, firewalls and remote-access gateways remain the most-exploited initial access '
                    . 'vector; keep them on the shortest possible patch SLA and disable unused management interfaces.';
        }

        if ($regionLabel !== '') {
            $recs[] = sprintf(
                '**Regional engagement:** subscribe to the %s government feeds referenced in section 5 and report incidents '
                . 'to the national CERT/NCSC — early reporting often unlocks assistance and sector-wide warning.',
                $regionLabel
            );
        }

        $recs[] = '**Standing hygiene:** phishing-resistant MFA everywhere, tested offline backups, an exercised '
                . 'incident-response plan, and user awareness of current phishing/social-engineering lures.';

        return $recs;
    }

    private function newsBullet(NewsItem $item, int $now, bool $showMatches): string
    {
        $age = $item->ageDays($now);
        $ageText = $age <= 0 ? 'today' : ($age === 1 ? 'yesterday' : $age . ' days ago');
        $line = sprintf(
            '- **%s** — _%s, %s (%s)_',
            $item->title,
            $item->source,
            gmdate('j M Y', $item->timestamp),
            $ageText
        );
        if ($item->summary !== '') {
            $line .= "\n  " . $item->summary;
        }
        if ($showMatches && $item->matchedKeywords !== []) {
            $line .= "\n  _Relevance: matched " . implode(', ', array_slice($item->matchedKeywords, 0, 5)) . '_';
        }
        if ($item->link !== '') {
            $line .= "\n  <" . $item->link . '>';
        }
        return $line;
    }

    private function oneLine(string $text, int $max = 200): string
    {
        $text = trim(preg_replace('/\s+/', ' ', $text) ?? $text);
        return mb_strlen($text) > $max ? mb_substr($text, 0, $max - 3) . '...' : $text;
    }
}
