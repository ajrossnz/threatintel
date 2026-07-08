<?php

namespace ThreatIntel\Source;

use RuntimeException;
use ThreatIntel\Model\OrgProfile;

/**
 * Parses the user-editable ORGDESCRIPTION.md into an OrgProfile.
 *
 * The file is a set of "## Heading" sections. Headings are matched loosely
 * (case/punctuation insensitive), so "## Products & Services" and
 * "## products and services" both work. HTML comments are treated as
 * instructions to the human editor and stripped before parsing.
 */
class MarkdownFileSource implements OrgProfileSourceInterface
{
    public function __construct(private readonly string $path)
    {
    }

    public function describeOrigin(): string
    {
        return 'Markdown file: ' . $this->path;
    }

    public function load(): OrgProfile
    {
        if (!is_file($this->path) || !is_readable($this->path)) {
            throw new RuntimeException(
                "Organization description not found or unreadable: {$this->path}\n" .
                "Copy the ORGDESCRIPTION.md template, fill it in, and run again."
            );
        }

        $markdown = (string)file_get_contents($this->path);
        $sections = $this->splitSections($markdown);

        $profile = OrgProfile::fromArray([
            'name'               => $this->sectionText($sections, ['company name', 'organization name', 'name']),
            'region'             => $this->firstLine($this->sectionText($sections, ['region', 'country', 'location'])),
            'websites'           => $this->sectionUrls($sections, ['websites', 'company websites', 'website', 'web']),
            'github'             => $this->sectionUrls($sections, ['github', 'github links', 'source code', 'repositories']),
            'industry'           => $this->sectionText($sections, ['industry', 'industry sector', 'sector']),
            'size'               => $this->sectionText($sections, ['company size', 'size', 'headcount']),
            'products_services'  => $this->sectionText($sections, ['products services', 'products and services', 'products', 'services']),
            'technologies'       => $this->sectionList($sections, ['technologies', 'technology stack', 'tech stack', 'stack']),
            'compliance'         => $this->sectionText($sections, ['compliance regulatory', 'compliance', 'regulatory']),
            'additional_context' => $this->sectionText($sections, ['additional context', 'additional information', 'other', 'notes']),
            'raw_sections'       => $sections,
        ]);

        if ($profile->region === '' ) {
            fwrite(STDERR, "warning: no Region section found in {$this->path}; regional advisories will be skipped.\n");
        }

        return $profile;
    }

    /**
     * @return array<string,string> normalized heading => section body
     */
    private function splitSections(string $markdown): array
    {
        // Instructions to the editor live in HTML comments; remove them.
        $markdown = preg_replace('/<!--.*?-->/s', '', $markdown) ?? $markdown;

        $sections = [];
        $current  = null;
        foreach (preg_split('/\R/', $markdown) ?: [] as $line) {
            if (preg_match('/^\s{0,3}#{2,3}\s+(.+?)\s*$/', $line, $m)) {
                $current = $this->normalizeHeading($m[1]);
                $sections[$current] = $sections[$current] ?? '';
                continue;
            }
            if ($current !== null) {
                $sections[$current] .= $line . "\n";
            }
        }

        return array_map('trim', $sections);
    }

    private function normalizeHeading(string $heading): string
    {
        $heading = mb_strtolower($heading);
        $heading = preg_replace('/[^a-z0-9 ]+/', ' ', $heading) ?? $heading;
        return trim(preg_replace('/\s+/', ' ', $heading) ?? $heading);
    }

    /** @param string[] $names */
    private function sectionText(array $sections, array $names): string
    {
        foreach ($names as $name) {
            if (($sections[$name] ?? '') !== '') {
                return $sections[$name];
            }
        }
        return '';
    }

    /**
     * Bullet items (or non-empty lines) of the first matching section.
     *
     * @param string[] $names
     * @return string[]
     */
    private function sectionList(array $sections, array $names): array
    {
        $text  = $this->sectionText($sections, $names);
        $items = [];
        foreach (preg_split('/\R/', $text) ?: [] as $line) {
            $line = preg_replace('/^\s*(?:[-*+•]|\d+[.)])\s*/', '', trim($line)) ?? '';
            if ($line !== '') {
                $items[] = $line;
            }
        }
        return $items;
    }

    /**
     * All URLs found in the first matching section (bare or [markdown](links)).
     *
     * @param string[] $names
     * @return string[]
     */
    private function sectionUrls(array $sections, array $names): array
    {
        $text = $this->sectionText($sections, $names);
        preg_match_all('~https?://[^\s)\]>"\'`]+~i', $text, $m);
        return array_values(array_unique(array_map(
            fn(string $u) => rtrim($u, '.,;'),
            $m[0]
        )));
    }

    private function firstLine(string $text): string
    {
        $lines = preg_split('/\R/', trim($text)) ?: [];
        $first = trim($lines[0] ?? '');
        return trim(preg_replace('/^\s*(?:[-*+•]|\d+[.)])\s*/', '', $first) ?? $first);
    }
}
