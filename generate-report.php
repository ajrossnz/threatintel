#!/usr/bin/env php
<?php

/**
 * Threat Intelligence Report Generator
 *
 * Reads an organization description (ORGDESCRIPTION.md by default), collects
 * current and recent (last ~3 months) threat intelligence from reputable
 * news sources, regional government feeds, the CISA KEV catalog, the NVD,
 * and — when GitHub links are provided — the organization's repositories and
 * Dependabot alerts, then writes a one-to-three page customized markdown
 * report.
 *
 * Usage:
 *   php generate-report.php [options]
 *
 * Options:
 *   --input <file>     Organization description markdown (default: ORGDESCRIPTION.md)
 *   --output <file>    Report path (default: reports/ThreatIntel-<Company>-<date>.md)
 *   --days <n>         Lookback window in days (default: 90)
 *   --source <name>    Profile source: "markdown" (default) or "database" (planned)
 *   --org-id <n>       Organization id, used with --source database
 *   --skip-nvd         Skip the (slow, rate-limited) NVD keyword queries
 *   --help             Show this help
 *
 * Environment:
 *   GITHUB_TOKEN / GH_TOKEN   enables Dependabot alert collection and raises
 *                             GitHub API rate limits
 *   NVD_API_KEY               raises NVD API rate limits
 */

declare(strict_types=1);

require __DIR__ . '/src/autoload.php';

use ThreatIntel\Http\HttpClient;
use ThreatIntel\Intel\GitHubCollector;
use ThreatIntel\Intel\KevCollector;
use ThreatIntel\Intel\NewsCollector;
use ThreatIntel\Intel\NvdCollector;
use ThreatIntel\Intel\RelevanceScorer;
use ThreatIntel\Report\ReportGenerator;
use ThreatIntel\Source\DatabaseSource;
use ThreatIntel\Source\MarkdownFileSource;

$options = getopt('', ['input:', 'output:', 'days:', 'source:', 'org-id:', 'skip-nvd', 'help']);
if (isset($options['help'])) {
    $doc = (string)file_get_contents(__FILE__);
    preg_match('!/\*\*(.*?)\*/!s', $doc, $m);
    echo preg_replace('/^ \* ?/m', '', trim($m[1] ?? '')) . "\n";
    exit(0);
}

$config       = require __DIR__ . '/config/config.php';
$lookbackDays = max(7, (int)($options['days'] ?? $config['lookback_days']));
$now          = time();

// ---------------------------------------------------------------------------
// 1. Load the organization profile.
//
// The source is pluggable: today a markdown file, later a database table.
// Everything downstream depends only on OrgProfile, not on where it came from.
// ---------------------------------------------------------------------------
$sourceName = (string)($options['source'] ?? 'markdown');
$source = match ($sourceName) {
    'markdown' => new MarkdownFileSource((string)($options['input'] ?? __DIR__ . '/ORGDESCRIPTION.md')),
    'database' => new DatabaseSource(
        pdo: null, // future: new PDO(getenv('THREATINTEL_DSN') ?: '...')
        orgId: (int)($options['org-id'] ?? 0),
    ),
    default    => null,
};
if ($source === null) {
    fwrite(STDERR, "error: unknown --source \"{$sourceName}\" (expected: markdown, database)\n");
    exit(2);
}

try {
    $profile = $source->load();
} catch (Throwable $e) {
    fwrite(STDERR, 'error: ' . $e->getMessage() . "\n");
    exit(2);
}

fwrite(STDERR, "Organization: {$profile->name}" . ($profile->region !== '' ? " ({$profile->region})" : '') . "\n");

// ---------------------------------------------------------------------------
// 2. Resolve the region to its government feed set.
// ---------------------------------------------------------------------------
$regionLabel = '';
$regionNote  = '';
$regionFeeds = [];
$regionText  = mb_strtolower($profile->region);
foreach ($config['regions'] as $key => $regionConfig) {
    $candidates = array_merge([$key], $regionConfig['aliases'] ?? []);
    foreach ($candidates as $candidate) {
        if ($regionText !== '' && preg_match('/\b' . preg_quote($candidate, '/') . '\b/', $regionText)) {
            $regionLabel = $regionConfig['label'];
            $regionNote  = $regionConfig['note'] ?? '';
            $regionFeeds = $regionConfig['feeds'] ?? [];
            break 2;
        }
    }
}
if ($profile->region !== '' && $regionLabel === '') {
    fwrite(STDERR, "warning: region \"{$profile->region}\" has no configured government feeds; using global sources only.\n");
}

// ---------------------------------------------------------------------------
// 3. Collect intelligence. Every collector fails soft; gaps are recorded and
//    disclosed in the report footer.
// ---------------------------------------------------------------------------
$http          = new HttpClient();
$coverageNotes = [];

fwrite(STDERR, "Fetching GitHub context...\n");
$githubCollector = new GitHubCollector($http);
$github          = $githubCollector->collect($profile);
$coverageNotes   = array_merge($coverageNotes, $githubCollector->notes);

fwrite(STDERR, "Fetching news and advisory feeds...\n");
$newsCollector = new NewsCollector($http);
$news = $newsCollector->collect(
    array_merge($config['global_feeds'], $regionFeeds),
    $now - $lookbackDays * 86400
);
if ($newsCollector->failures !== []) {
    $coverageNotes[] = 'Unreachable feeds: ' . implode(', ', $newsCollector->failures) . '.';
}
fwrite(STDERR, '  ' . count($news) . " items in window.\n");

(new RelevanceScorer())->score($news, $profile, $github['derived_keywords']);

fwrite(STDERR, "Fetching CISA Known Exploited Vulnerabilities catalog...\n");
$kevCollector = new KevCollector($http);
$kev          = $kevCollector->collect($profile, $now, $lookbackDays);
if ($kevCollector->failure !== null) {
    $coverageNotes[] = $kevCollector->failure . '.';
}

$nvd = [];
if (!isset($options['skip-nvd']) && $profile->technologies !== []) {
    fwrite(STDERR, "Querying NVD for recent CVEs in declared technologies (rate limited, may take a moment)...\n");
    $nvdCollector = new NvdCollector($http);
    $nvd          = $nvdCollector->collect($profile, $now, $lookbackDays);
    if ($nvdCollector->failures !== []) {
        $coverageNotes[] = 'NVD queries failed: ' . implode(', ', $nvdCollector->failures) . '.';
    }
}

// ---------------------------------------------------------------------------
// 4. Generate and write the report.
// ---------------------------------------------------------------------------
$report = (new ReportGenerator())->generate(
    profile:           $profile,
    news:              $news,
    kev:               $kev,
    nvd:               $nvd,
    github:            $github,
    regionLabel:       $regionLabel,
    regionNote:        $regionNote,
    coverageNotes:     $coverageNotes,
    originDescription: $source->describeOrigin(),
    now:               $now,
    currentWindowDays: (int)$config['current_window_days'],
    lookbackDays:      $lookbackDays,
);

$slug = preg_replace('/[^A-Za-z0-9]+/', '-', $profile->name) ?: 'organization';
$outputPath = (string)($options['output'] ?? __DIR__ . '/reports/ThreatIntel-' . trim($slug, '-') . '-' . gmdate('Y-m-d', $now) . '.md');

$dir = dirname($outputPath);
if (!is_dir($dir) && !mkdir($dir, 0775, true) && !is_dir($dir)) {
    fwrite(STDERR, "error: cannot create output directory {$dir}\n");
    exit(2);
}
file_put_contents($outputPath, $report);

fwrite(STDERR, "\nReport written to: {$outputPath}\n\n");
echo $report . "\n";
