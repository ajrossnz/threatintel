<?php

namespace ThreatIntel\Intel;

use ThreatIntel\Http\HttpClientInterface;
use ThreatIntel\Model\OrgProfile;

/**
 * Recent CVEs from the NVD 2.0 API, keyword-searched against the
 * organization's declared technologies. Unauthenticated NVD access is heavily
 * rate limited, so we cap the number of keywords queried and pause between
 * calls; set NVD_API_KEY in the environment for faster, more generous limits.
 */
class NvdCollector
{
    private const API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    private const MAX_KEYWORDS = 4;
    private const RESULTS_PER_KEYWORD = 6;

    /** @var string[] */
    public array $failures = [];

    public function __construct(
        private readonly HttpClientInterface $http,
        private readonly int $sleepBetweenCallsSeconds = 2,
    ) {
    }

    /**
     * @return array<int,array{cve:string,summary:string,severity:string,score:string,published:string,keyword:string}>
     */
    public function collect(OrgProfile $profile, int $now, int $lookbackDays): array
    {
        $keywords = $this->pickKeywords($profile);
        if ($keywords === []) {
            return [];
        }

        $start = gmdate('Y-m-d\TH:i:s.000', $now - $lookbackDays * 86400);
        $end   = gmdate('Y-m-d\TH:i:s.000', $now);

        $headers = ['Accept: application/json'];
        $apiKey  = getenv('NVD_API_KEY');
        if ($apiKey) {
            $headers[] = 'apiKey: ' . $apiKey;
        }

        $results = [];
        $seen    = [];
        foreach ($keywords as $i => $keyword) {
            if ($i > 0 && $this->sleepBetweenCallsSeconds > 0) {
                sleep($this->sleepBetweenCallsSeconds);
            }

            $url = self::API_URL . '?' . http_build_query([
                'keywordSearch'  => $keyword,
                'pubStartDate'   => $start,
                'pubEndDate'     => $end,
                'resultsPerPage' => self::RESULTS_PER_KEYWORD,
                'noRejected'     => '',
            ]);

            $response = $this->http->get($url, $headers);
            if ($response === null || $response['status'] >= 400) {
                $this->failures[] = "NVD query for \"{$keyword}\"";
                continue;
            }

            $data = json_decode($response['body'], true);
            foreach ((array)($data['vulnerabilities'] ?? []) as $wrap) {
                $cve = $wrap['cve'] ?? [];
                $id  = (string)($cve['id'] ?? '');
                if ($id === '' || isset($seen[$id])) {
                    continue;
                }
                $seen[$id] = true;

                $description = '';
                foreach ((array)($cve['descriptions'] ?? []) as $desc) {
                    if (($desc['lang'] ?? '') === 'en') {
                        $description = (string)$desc['value'];
                        break;
                    }
                }

                [$severity, $score] = $this->cvss($cve);

                $results[] = [
                    'cve'       => $id,
                    'summary'   => mb_strlen($description) > 240 ? mb_substr($description, 0, 237) . '...' : $description,
                    'severity'  => $severity,
                    'score'     => $score,
                    'published' => substr((string)($cve['published'] ?? ''), 0, 10),
                    'keyword'   => $keyword,
                ];
            }
        }

        usort($results, fn(array $a, array $b) => (float)$b['score'] <=> (float)$a['score']);
        return $results;
    }

    /** @return string[] */
    private function pickKeywords(OrgProfile $profile): array
    {
        $keywords = [];
        foreach ($profile->technologies as $tech) {
            // Use the product name up to any version/parenthetical, e.g.
            // "PHP 8.3 (Laravel)" -> "PHP"; keep multi-word names like "SQL Server".
            $clean = trim(preg_replace('/[\d.()].*$/', '', $tech) ?? $tech);
            if (mb_strlen($clean) >= 3) {
                $keywords[mb_strtolower($clean)] = $clean;
            }
            if (count($keywords) >= self::MAX_KEYWORDS) {
                break;
            }
        }
        return array_values($keywords);
    }

    /** @return array{0:string,1:string} severity, score */
    private function cvss(array $cve): array
    {
        $metrics = (array)($cve['metrics'] ?? []);
        foreach (['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2'] as $key) {
            foreach ((array)($metrics[$key] ?? []) as $metric) {
                $data = $metric['cvssData'] ?? [];
                if (isset($data['baseScore'])) {
                    return [
                        (string)($data['baseSeverity'] ?? $metric['baseSeverity'] ?? ''),
                        (string)$data['baseScore'],
                    ];
                }
            }
        }
        return ['', ''];
    }
}
