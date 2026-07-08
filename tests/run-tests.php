<?php

/**
 * Lightweight end-to-end tests. No framework needed:
 *   php tests/run-tests.php
 *
 * Uses a fake HTTP client with fixture payloads so the parser, scorer,
 * collectors and report generator are exercised without network access.
 */

declare(strict_types=1);

require __DIR__ . '/../src/autoload.php';

use ThreatIntel\Http\HttpClientInterface;
use ThreatIntel\Intel\GitHubCollector;
use ThreatIntel\Intel\KevCollector;
use ThreatIntel\Intel\NewsCollector;
use ThreatIntel\Intel\RelevanceScorer;
use ThreatIntel\Model\OrgProfile;
use ThreatIntel\Report\ReportGenerator;
use ThreatIntel\Source\MarkdownFileSource;

$failures = 0;
function check(bool $condition, string $label): void
{
    global $failures;
    if ($condition) {
        echo "  ok: {$label}\n";
    } else {
        $failures++;
        echo "FAIL: {$label}\n";
    }
}

class FakeHttpClient implements HttpClientInterface
{
    /** @param array<string,string> $routes substring => body */
    public function __construct(private readonly array $routes)
    {
    }

    public function get(string $url, array $headers = []): ?array
    {
        foreach ($this->routes as $needle => $body) {
            if (str_contains($url, $needle)) {
                return ['status' => 200, 'body' => $body];
            }
        }
        return null; // simulate unreachable host
    }
}

$now = time();
$rfc822 = fn(int $ts) => gmdate('D, d M Y H:i:s', $ts) . ' GMT';

// ---------------------------------------------------------------------------
echo "MarkdownFileSource\n";
// ---------------------------------------------------------------------------
$profile = (new MarkdownFileSource(__DIR__ . '/../ORGDESCRIPTION.md'))->load();
check($profile->name === 'Example Widgets Ltd', 'parses company name');
check($profile->region === 'New Zealand', 'parses region');
check(in_array('https://www.example.co.nz', $profile->websites, true), 'parses website URLs');
check($profile->githubLinks === ['https://github.com/example-org'], 'parses github links');
check(in_array('PHP 8 (Laravel)', $profile->technologies, true), 'parses technology list');
check(str_contains($profile->productsServices, 'card payments'), 'parses products section');

$keywords = $profile->keywords();
check(isset($keywords['laravel']) && $keywords['laravel'] >= 3, 'derives tech keywords');
check(isset($keywords['fortinet']), 'derives vendor keywords');
check(!isset($keywords['the']), 'drops stopwords');

// Same shape a DB row would have — proves the future database seam works.
$fromDb = OrgProfile::fromArray([
    'name'         => 'DB Org',
    'region'       => 'Australia',
    'technologies' => "PHP\nAWS",
    'websites'     => 'https://a.example, https://b.example',
]);
check($fromDb->name === 'DB Org' && $fromDb->technologies === ['PHP', 'AWS']
    && count($fromDb->websites) === 2, 'OrgProfile::fromArray hydrates DB-style rows');

// ---------------------------------------------------------------------------
echo "NewsCollector + RelevanceScorer\n";
// ---------------------------------------------------------------------------
$rss = <<<XML
<?xml version="1.0"?>
<rss version="2.0"><channel><title>Feed</title>
<item><title>Critical Laravel RCE exploited in the wild</title>
  <link>https://news.example/laravel-rce</link>
  <description>Attackers exploit a deserialization flaw in Laravel apps.</description>
  <pubDate>{$rfc822($now - 2 * 86400)}</pubDate></item>
<item><title>Celebrity gossip roundup</title>
  <link>https://news.example/gossip</link>
  <description>Nothing security related.</description>
  <pubDate>{$rfc822($now - 3 * 86400)}</pubDate></item>
<item><title>Fortinet FortiGate zero-day under attack</title>
  <link>https://news.example/fortigate</link>
  <description>New FortiGate vulnerability sees mass exploitation.</description>
  <pubDate>{$rfc822($now - 40 * 86400)}</pubDate></item>
<item><title>Ancient item outside the window</title>
  <link>https://news.example/old</link>
  <description>Too old to include.</description>
  <pubDate>{$rfc822($now - 200 * 86400)}</pubDate></item>
</channel></rss>
XML;

$atom = <<<XML
<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>NCSC</title>
<entry><title>NCSC NZ advisory: patch your VPN gateways</title>
  <link rel="alternate" href="https://ncsc.example/advisory"/>
  <summary>NZ organisations urged to patch edge devices.</summary>
  <updated>{$rfc822($now - 5 * 86400)}</updated></entry>
</feed>
XML;

$collector = new NewsCollector(new FakeHttpClient([
    'goodfeed'  => $rss,
    'atomfeed'  => $atom,
]));
$news = $collector->collect([
    ['name' => 'Good Feed', 'urls' => ['https://dead.example/feed', 'https://ok.example/goodfeed']],
    ['name' => 'NCSC NZ',   'urls' => ['https://ok.example/atomfeed'], 'regional' => true],
    ['name' => 'Dead Feed', 'urls' => ['https://dead.example/nope']],
], $now - 90 * 86400);

check(count($news) === 4, 'collects RSS + Atom items inside window, skips old ones (got ' . count($news) . ')');
check($collector->failures === ['Dead Feed'], 'records unreachable feeds, uses fallback URLs');
check($news[0]->timestamp >= $news[1]->timestamp, 'sorts newest first');
$regionalItems = array_filter($news, fn($i) => $i->regional);
check(count($regionalItems) === 1, 'flags regional items');

(new RelevanceScorer())->score($news, $profile, ['php']);
$byTitle = [];
foreach ($news as $item) {
    $byTitle[substr($item->title, 0, 20)] = $item;
}
check(($byTitle['Critical Laravel RCE'] ?? null)?->score > 0, 'scores Laravel item as relevant');
check(in_array('laravel', $byTitle['Critical Laravel RCE']->matchedKeywords, true), 'records matched keywords');
check(($byTitle['Celebrity gossip roun'] ?? $byTitle['Celebrity gossip rou'])->score === 0, 'gossip item scores zero');
check(($byTitle['Fortinet FortiGate z'] ?? null)?->score > 0, 'scores Fortinet item as relevant');

// ---------------------------------------------------------------------------
echo "KevCollector\n";
// ---------------------------------------------------------------------------
$kevJson = json_encode(['vulnerabilities' => [
    [
        'cveID' => 'CVE-2026-1111', 'vendorProject' => 'Fortinet', 'product' => 'FortiOS',
        'vulnerabilityName' => 'FortiOS auth bypass', 'dateAdded' => gmdate('Y-m-d', $now - 10 * 86400),
        'knownRansomwareCampaignUse' => 'Known',
    ],
    [
        'cveID' => 'CVE-2026-2222', 'vendorProject' => 'SomeVendor', 'product' => 'OtherProduct',
        'vulnerabilityName' => 'Unrelated bug', 'dateAdded' => gmdate('Y-m-d', $now - 5 * 86400),
        'knownRansomwareCampaignUse' => 'Unknown',
    ],
    [
        'cveID' => 'CVE-2020-9999', 'vendorProject' => 'Old', 'product' => 'Thing',
        'vulnerabilityName' => 'Very old', 'dateAdded' => '2020-01-01',
        'knownRansomwareCampaignUse' => 'Unknown',
    ],
]]);
$kev = (new KevCollector(new FakeHttpClient(['known_exploited' => $kevJson])))
    ->collect($profile, $now, 90);
check(count($kev['matched']) === 1 && $kev['matched'][0]['cve'] === 'CVE-2026-1111', 'matches KEV against stack');
check(count($kev['recent']) === 1 && $kev['recent'][0]['cve'] === 'CVE-2026-2222', 'lists recent non-matching KEV');

// ---------------------------------------------------------------------------
echo "GitHubCollector\n";
// ---------------------------------------------------------------------------
$reposJson = json_encode([
    ['full_name' => 'example-org/shop'],
    ['full_name' => 'example-org/api'],
]);
$repoShop = json_encode([
    'full_name' => 'example-org/shop', 'description' => 'E-commerce storefront',
    'language' => 'PHP', 'topics' => ['laravel', 'ecommerce'], 'pushed_at' => '2026-07-01T00:00:00Z',
]);
$repoApi = json_encode([
    'full_name' => 'example-org/api', 'description' => 'Backend API',
    'language' => 'TypeScript', 'topics' => ['nodejs'], 'pushed_at' => '2026-06-20T00:00:00Z',
]);
putenv('GITHUB_TOKEN'); // ensure the no-token path is what we exercise
putenv('GH_TOKEN');
$githubCollector = new GitHubCollector(new FakeHttpClient([
    '/users/example-org/repos' => $reposJson,
    '/repos/example-org/shop'  => $repoShop,
    '/repos/example-org/api'   => $repoApi,
]));
$github = $githubCollector->collect($profile);
check($github['accounts'] === ['example-org'], 'parses account from link');
check(count($github['repos']) === 2, 'fetches repo metadata');
check(($github['languages']['PHP'] ?? 0) === 1, 'aggregates languages');
check(in_array('laravel', $github['derived_keywords'], true), 'derives keywords from topics');
check($github['dependabot'] === [] && !$github['dependabot_available'], 'dependabot skipped without token');
check($githubCollector->notes !== [], 'notes explain missing dependabot access');

// ---------------------------------------------------------------------------
echo "ReportGenerator\n";
// ---------------------------------------------------------------------------
$report = (new ReportGenerator())->generate(
    profile: $profile,
    news: $news,
    kev: $kev,
    nvd: [[
        'cve' => 'CVE-2026-3333', 'summary' => 'SQL injection in a Laravel package.',
        'severity' => 'HIGH', 'score' => '8.8', 'published' => '2026-06-15', 'keyword' => 'PHP',
    ]],
    github: $github,
    regionLabel: 'New Zealand',
    regionNote: 'Government context: NCSC NZ.',
    coverageNotes: ['Unreachable feeds: Dead Feed.'],
    originDescription: 'Markdown file: ORGDESCRIPTION.md (test)',
    now: $now,
    currentWindowDays: 14,
    lookbackDays: 90,
);

check(str_contains($report, '# Threat Intelligence Report — Example Widgets Ltd'), 'report has title');
check(str_contains($report, '## 1. Executive Summary'), 'report has executive summary');
check(str_contains($report, 'CVE-2026-1111'), 'report includes matched KEV entry');
check(str_contains($report, 'Critical Laravel RCE exploited in the wild'), 'report includes targeted news');
check(str_contains($report, 'NCSC NZ advisory'), 'report includes regional advisory');
check(str_contains($report, 'Regional Advisories — New Zealand'), 'report has regional section');
check(str_contains($report, 'CVE-2026-3333'), 'report includes NVD watch item');
check(str_contains($report, 'example-org/shop'), 'report includes GitHub analysis');
check(str_contains($report, 'Recommended Actions'), 'report includes recommendations');
check(str_contains($report, 'Patch immediately'), 'KEV match drives patch-now recommendation');
check(str_contains($report, 'Edge devices'), 'Fortinet in stack drives edge-device recommendation');
check(str_contains($report, 'Unreachable feeds: Dead Feed'), 'coverage gaps disclosed');
$targetedSections = substr($report, 0, (int)strpos($report, 'General Threat Landscape'));
check(!str_contains($targetedSections, 'Celebrity gossip'), 'irrelevant news kept out of targeted sections');
check(str_contains($report, 'Celebrity gossip'), 'zero-score current items still shown as general landscape');

$approxPages = str_word_count(strip_tags($report)) / 500; // ~500 words/page
check($approxPages >= 0.5 && $approxPages <= 3.5, sprintf('report length ~%.1f pages (target 1-3)', $approxPages));

// ---------------------------------------------------------------------------
echo "\n" . ($failures === 0 ? "All tests passed.\n" : "{$failures} test(s) FAILED.\n");
exit($failures === 0 ? 0 : 1);
