<?php

namespace ThreatIntel\Model;

/**
 * Value object describing the organization we are building a threat
 * intelligence report for.
 *
 * Deliberately storage-agnostic: today it is hydrated from ORGDESCRIPTION.md,
 * in a later version it will be hydrated from a database row via
 * OrgProfile::fromArray() (see Source\DatabaseSource).
 */
class OrgProfile
{
    public string $name = 'Unknown Organization';
    public string $region = '';

    /** @var string[] Company website URLs */
    public array $websites = [];

    /** @var string[] GitHub account/repository URLs */
    public array $githubLinks = [];

    public string $industry = '';
    public string $size = '';
    public string $productsServices = '';

    /** @var string[] Declared technologies (e.g. "PHP", "AWS", "Fortinet") */
    public array $technologies = [];

    public string $compliance = '';
    public string $additionalContext = '';

    /** @var array<string,string> Every raw section from the source, keyed by normalized heading */
    public array $rawSections = [];

    /**
     * Hydrate from an associative array. This is the seam that lets a future
     * database-backed source (SELECT ... FROM org_profiles) build the same
     * object the markdown parser builds today. List fields accept either an
     * array or a newline/comma separated string (as a DB text column would be).
     */
    public static function fromArray(array $data): self
    {
        $p = new self();
        $p->name              = trim((string)($data['name'] ?? $data['company_name'] ?? '')) ?: $p->name;
        $p->region            = trim((string)($data['region'] ?? ''));
        $p->websites          = self::toList($data['websites'] ?? []);
        $p->githubLinks       = self::toList($data['github'] ?? $data['github_links'] ?? []);
        $p->industry          = trim((string)($data['industry'] ?? ''));
        $p->size              = trim((string)($data['size'] ?? $data['company_size'] ?? ''));
        $p->productsServices  = trim((string)($data['products_services'] ?? $data['products'] ?? ''));
        $p->technologies      = self::toList($data['technologies'] ?? []);
        $p->compliance        = trim((string)($data['compliance'] ?? ''));
        $p->additionalContext = trim((string)($data['additional_context'] ?? $data['notes'] ?? ''));
        $p->rawSections       = is_array($data['raw_sections'] ?? null) ? $data['raw_sections'] : [];
        return $p;
    }

    /** @return string[] */
    private static function toList(mixed $value): array
    {
        if (is_array($value)) {
            return array_values(array_filter(array_map('trim', $value)));
        }
        $parts = preg_split('/[\r\n,]+/', (string)$value) ?: [];
        return array_values(array_filter(array_map('trim', $parts)));
    }

    /**
     * Keywords describing this organization, used to score how relevant a
     * given threat item is. Returns keyword => weight.
     *
     * @return array<string,int>
     */
    public function keywords(): array
    {
        $kw = [];
        $add = function (string $term, int $weight) use (&$kw): void {
            $term = mb_strtolower(trim($term, " \t-*•.,;:"));
            if (mb_strlen($term) >= 3 && !isset($kw[$term])) {
                $kw[$term] = $weight;
            }
        };

        $add($this->name, 5);
        foreach ($this->technologies as $tech) {
            // "PHP 8.3 (Laravel)" -> "php 8.3 (laravel)", "php", "laravel"
            $add($tech, 4);
            foreach (preg_split('/[\s\/(),]+/', $tech) ?: [] as $word) {
                if (!is_numeric($word) && !preg_match('/^v?[\d.]+$/', $word)) {
                    $add($word, 3);
                }
            }
        }
        foreach (preg_split('/[\s\/,&]+/', $this->industry) ?: [] as $word) {
            $add($word, 2);
        }
        foreach (preg_split('/[\s,]+/', $this->productsServices) ?: [] as $word) {
            if (mb_strlen($word) >= 5) { // only distinctive words from free text
                $add($word, 1);
            }
        }
        $add($this->region, 2);

        // Drop words too generic to signal relevance.
        foreach (['the', 'and', 'with', 'for', 'from', 'services', 'service', 'software',
                  'company', 'limited', 'ltd', 'inc', 'platform', 'online', 'other',
                  'their', 'that', 'this', 'based', 'using', 'including'] as $stop) {
            unset($kw[$stop]);
        }

        return $kw;
    }
}
