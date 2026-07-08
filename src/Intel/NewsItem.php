<?php

namespace ThreatIntel\Intel;

/** A single news/advisory item pulled from a feed. */
class NewsItem
{
    public function __construct(
        public readonly string $title,
        public readonly string $link,
        public readonly string $summary,
        public readonly int $timestamp,
        public readonly string $source,
        public readonly bool $regional = false,
    ) {
    }

    public int $score = 0;

    /** @var string[] Which org keywords this item matched */
    public array $matchedKeywords = [];

    public function ageDays(int $now): int
    {
        return (int)floor(($now - $this->timestamp) / 86400);
    }
}
