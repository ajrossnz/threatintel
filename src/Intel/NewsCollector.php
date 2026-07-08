<?php

namespace ThreatIntel\Intel;

use SimpleXMLElement;
use ThreatIntel\Http\HttpClientInterface;

/**
 * Pulls items from RSS/Atom feeds (global security press + regional
 * government feeds such as NCSC NZ or CISA, selected in config/config.php).
 *
 * Each configured feed may list several candidate URLs; the first one that
 * fetches and parses wins. Feeds that fail are recorded in $failures and
 * reported in the report footer instead of aborting the run.
 */
class NewsCollector
{
    /** @var string[] */
    public array $failures = [];

    public function __construct(private readonly HttpClientInterface $http)
    {
    }

    /**
     * @param array<int,array{name:string,urls:string[],regional?:bool}> $feeds
     * @return NewsItem[]
     */
    public function collect(array $feeds, int $sinceTimestamp): array
    {
        $items = [];
        foreach ($feeds as $feed) {
            $fetched = false;
            foreach ($feed['urls'] as $url) {
                $response = $this->http->get($url, ['Accept: application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8']);
                if ($response === null || $response['status'] >= 400 || trim($response['body']) === '') {
                    continue;
                }
                $parsed = $this->parseFeed($response['body'], $feed['name'], (bool)($feed['regional'] ?? false));
                if ($parsed === null) {
                    continue;
                }
                foreach ($parsed as $item) {
                    if ($item->timestamp >= $sinceTimestamp) {
                        $items[] = $item;
                    }
                }
                $fetched = true;
                break;
            }
            if (!$fetched) {
                $this->failures[] = $feed['name'];
            }
        }

        usort($items, fn(NewsItem $a, NewsItem $b) => $b->timestamp <=> $a->timestamp);
        return $items;
    }

    /**
     * @return NewsItem[]|null null if the payload is not a parseable feed
     */
    private function parseFeed(string $xmlBody, string $sourceName, bool $regional): ?array
    {
        $previous = libxml_use_internal_errors(true);
        $xml = simplexml_load_string($xmlBody, SimpleXMLElement::class, LIBXML_NOCDATA);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);

        if ($xml === false) {
            return null;
        }

        $items = [];

        if (isset($xml->channel->item)) {                     // RSS 2.0
            foreach ($xml->channel->item as $item) {
                $items[] = new NewsItem(
                    title:     trim((string)$item->title),
                    link:      trim((string)$item->link),
                    summary:   $this->cleanSummary((string)$item->description),
                    timestamp: $this->toTimestamp((string)$item->pubDate ?: (string)$item->children('http://purl.org/dc/elements/1.1/')->date),
                    source:    $sourceName,
                    regional:  $regional,
                );
            }
        } elseif (isset($xml->entry)) {                       // Atom
            foreach ($xml->entry as $entry) {
                $link = '';
                foreach ($entry->link as $l) {
                    $rel = (string)$l['rel'];
                    if ($rel === '' || $rel === 'alternate') {
                        $link = (string)$l['href'];
                        break;
                    }
                }
                $items[] = new NewsItem(
                    title:     trim((string)$entry->title),
                    link:      $link,
                    summary:   $this->cleanSummary((string)($entry->summary ?: $entry->content)),
                    timestamp: $this->toTimestamp((string)($entry->updated ?: $entry->published)),
                    source:    $sourceName,
                    regional:  $regional,
                );
            }
        } else {
            return null;
        }

        return array_filter($items, fn(NewsItem $i) => $i->title !== '' && $i->timestamp > 0);
    }

    private function cleanSummary(string $html): string
    {
        $text = html_entity_decode(strip_tags($html), ENT_QUOTES | ENT_HTML5);
        $text = trim(preg_replace('/\s+/', ' ', $text) ?? $text);
        return mb_strlen($text) > 280 ? mb_substr($text, 0, 277) . '...' : $text;
    }

    private function toTimestamp(string $date): int
    {
        $ts = strtotime(trim($date));
        return $ts === false ? 0 : $ts;
    }
}
