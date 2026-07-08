<?php

namespace ThreatIntel\Intel;

use ThreatIntel\Model\OrgProfile;

/**
 * Scores each news item against the organization's keyword profile
 * (declared technologies, industry, products, region, plus keywords derived
 * from GitHub). Items with a score > 0 are "targeted" intelligence; the rest
 * remain useful as general landscape context.
 */
class RelevanceScorer
{
    /**
     * @param NewsItem[] $items
     * @param string[]   $extraKeywords e.g. GitHub-derived languages/topics
     * @return NewsItem[] the same items, with score/matchedKeywords set
     */
    public function score(array $items, OrgProfile $profile, array $extraKeywords = []): array
    {
        $keywords = $profile->keywords();
        foreach ($extraKeywords as $kw) {
            $kw = mb_strtolower(trim($kw));
            if (mb_strlen($kw) >= 3 && !isset($keywords[$kw])) {
                $keywords[$kw] = 3;
            }
        }

        foreach ($items as $item) {
            $haystack = mb_strtolower($item->title . ' ' . $item->summary);
            $score    = 0;
            $matched  = [];
            foreach ($keywords as $keyword => $weight) {
                if ($this->contains($haystack, (string)$keyword)) {
                    $score += $weight;
                    $matched[] = (string)$keyword;
                }
            }
            // Title hits are stronger signals than summary hits.
            $title = mb_strtolower($item->title);
            foreach ($matched as $keyword) {
                if ($this->contains($title, $keyword)) {
                    $score += 2;
                }
            }
            $item->score = $score;
            $item->matchedKeywords = $matched;
        }

        return $items;
    }

    /**
     * Word-boundary match so "go" doesn't hit "google" and "ios" doesn't hit
     * "bios". Multi-word keywords match as plain substrings.
     */
    private function contains(string $haystack, string $needle): bool
    {
        if (str_contains($needle, ' ')) {
            return str_contains($haystack, $needle);
        }
        return (bool)preg_match('/\b' . preg_quote($needle, '/') . '\b/u', $haystack);
    }
}
