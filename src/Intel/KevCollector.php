<?php

namespace ThreatIntel\Intel;

use ThreatIntel\Http\HttpClientInterface;
use ThreatIntel\Model\OrgProfile;

/**
 * CISA Known Exploited Vulnerabilities catalog — the authoritative
 * "actively exploited right now" list. We surface:
 *   - KEV entries whose vendor/product matches the organization's declared
 *     technology stack (any age within the lookback window x2, since a KEV
 *     match against your stack matters even if a few months old), and
 *   - the newest additions overall, as up-to-the-minute exploitation context.
 */
class KevCollector
{
    public const FEED_URL =
        'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

    public ?string $failure = null;

    public function __construct(private readonly HttpClientInterface $http)
    {
    }

    /**
     * @return array{matched: array<int,array<string,string>>, recent: array<int,array<string,string>>}
     */
    public function collect(OrgProfile $profile, int $now, int $lookbackDays): array
    {
        $response = $this->http->get(self::FEED_URL, ['Accept: application/json']);
        if ($response === null || $response['status'] >= 400) {
            $this->failure = 'CISA KEV catalog unreachable';
            return ['matched' => [], 'recent' => []];
        }

        $data = json_decode($response['body'], true);
        if (!is_array($data) || !isset($data['vulnerabilities'])) {
            $this->failure = 'CISA KEV catalog returned unexpected payload';
            return ['matched' => [], 'recent' => []];
        }

        $techTerms = [];
        foreach ($profile->technologies as $tech) {
            foreach (preg_split('/[\s\/(),]+/', mb_strtolower($tech)) ?: [] as $word) {
                if (mb_strlen($word) >= 3 && !preg_match('/^v?[\d.]+$/', $word)) {
                    $techTerms[$word] = true;
                }
            }
        }

        $matched = [];
        $recent  = [];
        foreach ($data['vulnerabilities'] as $vuln) {
            $added = strtotime((string)($vuln['dateAdded'] ?? '')) ?: 0;
            $ageDays = ($now - $added) / 86400;

            $entry = [
                'cve'     => (string)($vuln['cveID'] ?? ''),
                'vendor'  => (string)($vuln['vendorProject'] ?? ''),
                'product' => (string)($vuln['product'] ?? ''),
                'name'    => (string)($vuln['vulnerabilityName'] ?? ''),
                'added'   => (string)($vuln['dateAdded'] ?? ''),
                'ransomware' => (string)($vuln['knownRansomwareCampaignUse'] ?? 'Unknown'),
            ];

            $haystack = mb_strtolower($entry['vendor'] . ' ' . $entry['product']);
            $isMatch  = false;
            foreach (array_keys($techTerms) as $term) {
                if (str_contains($haystack, $term)) {
                    $isMatch = true;
                    $entry['matched_term'] = $term;
                    break;
                }
            }

            if ($isMatch && $ageDays <= $lookbackDays * 2) {
                $matched[] = $entry;
            } elseif ($ageDays <= $lookbackDays) {
                $recent[] = $entry;
            }
        }

        // Newest first; the report caps how many it prints.
        $byAdded = fn(array $a, array $b) => strcmp($b['added'], $a['added']);
        usort($matched, $byAdded);
        usort($recent, $byAdded);

        return ['matched' => $matched, 'recent' => $recent];
    }
}
