<?php

namespace ThreatIntel\Http;

interface HttpClientInterface
{
    /**
     * Perform a GET request.
     *
     * @param string   $url
     * @param string[] $headers Extra request headers ("Name: value" strings)
     * @return array{status:int, body:string}|null null on transport failure
     */
    public function get(string $url, array $headers = []): ?array;
}
