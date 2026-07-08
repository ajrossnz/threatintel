<?php

namespace ThreatIntel\Http;

/**
 * Small curl wrapper. Fails soft (returns null) so a dead feed or blocked
 * network never kills report generation. Honors HTTPS_PROXY/CURL_CA_BUNDLE
 * environment variables for proxied environments.
 */
class HttpClient implements HttpClientInterface
{
    private const USER_AGENT = 'ThreatIntelReportGenerator/1.0 (+https://github.com/ajrossnz/threatintel)';

    public function __construct(private readonly int $timeoutSeconds = 20)
    {
    }

    public function get(string $url, array $headers = []): ?array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return null;
        }

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 5,
            CURLOPT_TIMEOUT        => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_USERAGENT      => self::USER_AGENT,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_ENCODING       => '', // accept gzip/deflate
        ]);

        $proxy = getenv('HTTPS_PROXY') ?: getenv('https_proxy');
        if ($proxy) {
            curl_setopt($ch, CURLOPT_PROXY, $proxy);
        }
        $caBundle = getenv('CURL_CA_BUNDLE');
        if ($caBundle && is_file($caBundle)) {
            curl_setopt($ch, CURLOPT_CAINFO, $caBundle);
        }

        $body   = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        if ($body === false) {
            return null;
        }

        return ['status' => $status, 'body' => (string)$body];
    }
}
