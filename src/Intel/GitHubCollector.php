<?php

namespace ThreatIntel\Intel;

use ThreatIntel\Http\HttpClientInterface;
use ThreatIntel\Model\OrgProfile;

/**
 * If the org description links a GitHub account or repositories, work out
 * what kind of software the organization builds (languages, topics, repo
 * descriptions) and feed that back into relevance scoring, and — when a
 * token with sufficient scope is available (GITHUB_TOKEN / GH_TOKEN) — pull
 * open Dependabot alerts for the repositories.
 */
class GitHubCollector
{
    private const API = 'https://api.github.com';
    private const MAX_REPOS = 10;
    private const MAX_ALERT_REPOS = 6;

    /** @var string[] */
    public array $notes = [];

    public function __construct(private readonly HttpClientInterface $http)
    {
    }

    /**
     * @return array{
     *   accounts: string[],
     *   repos: array<int,array{full_name:string,description:string,language:string,topics:string[],pushed_at:string}>,
     *   languages: array<string,int>,
     *   derived_keywords: string[],
     *   dependabot: array<int,array{repo:string,severity:string,package:string,summary:string,cve:string,url:string}>,
     *   dependabot_available: bool,
     *   notes: string[]
     * }
     */
    public function collect(OrgProfile $profile): array
    {
        $result = [
            'accounts'             => [],
            'repos'                => [],
            'languages'            => [],
            'derived_keywords'     => [],
            'dependabot'           => [],
            'dependabot_available' => false,
            'notes'                => [],
        ];

        [$accounts, $explicitRepos] = $this->parseLinks($profile->githubLinks);
        if ($accounts === [] && $explicitRepos === []) {
            return $result;
        }
        $result['accounts'] = $accounts;

        $repoNames = $explicitRepos;
        foreach ($accounts as $account) {
            foreach ($this->listAccountRepos($account) as $name) {
                $repoNames[] = $name;
            }
        }
        $repoNames = array_slice(array_values(array_unique($repoNames)), 0, self::MAX_REPOS);

        foreach ($repoNames as $fullName) {
            $repo = $this->getJson("/repos/{$fullName}");
            if ($repo === null) {
                $this->notes[] = "Could not read repository {$fullName} (private, moved, or API unavailable).";
                continue;
            }
            $result['repos'][] = [
                'full_name'   => (string)($repo['full_name'] ?? $fullName),
                'description' => (string)($repo['description'] ?? ''),
                'language'    => (string)($repo['language'] ?? ''),
                'topics'      => array_map('strval', (array)($repo['topics'] ?? [])),
                'pushed_at'   => substr((string)($repo['pushed_at'] ?? ''), 0, 10),
            ];
        }

        foreach ($result['repos'] as $repo) {
            if ($repo['language'] !== '') {
                $result['languages'][$repo['language']] = ($result['languages'][$repo['language']] ?? 0) + 1;
            }
            foreach ($repo['topics'] as $topic) {
                $result['derived_keywords'][] = $topic;
            }
            if ($repo['language'] !== '') {
                $result['derived_keywords'][] = $repo['language'];
            }
        }
        arsort($result['languages']);
        $result['derived_keywords'] = array_values(array_unique(array_map(
            fn(string $k) => mb_strtolower($k),
            $result['derived_keywords']
        )));

        // Dependabot alerts require an authenticated token with repo/security access.
        if (getenv('GITHUB_TOKEN') || getenv('GH_TOKEN')) {
            $alertRepos = array_slice(array_column($result['repos'], 'full_name'), 0, self::MAX_ALERT_REPOS);
            foreach ($alertRepos as $fullName) {
                $alerts = $this->getJson("/repos/{$fullName}/dependabot/alerts?state=open&per_page=20");
                if ($alerts !== null && !array_is_list($alerts)) {
                    $alerts = null; // error object or unexpected payload, not an alert list
                }
                if ($alerts === null) {
                    $this->notes[] = "Dependabot alerts not accessible for {$fullName} (token scope, or alerts disabled).";
                    continue;
                }
                $result['dependabot_available'] = true;
                foreach ($alerts as $alert) {
                    $advisory = (array)($alert['security_advisory'] ?? []);
                    $result['dependabot'][] = [
                        'repo'     => $fullName,
                        'severity' => (string)($advisory['severity'] ?? ''),
                        'package'  => (string)($alert['dependency']['package']['name'] ?? ''),
                        'summary'  => (string)($advisory['summary'] ?? ''),
                        'cve'      => (string)($advisory['cve_id'] ?? ''),
                        'url'      => (string)($alert['html_url'] ?? ''),
                    ];
                }
            }
            $rank = ['critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3];
            usort($result['dependabot'], fn(array $a, array $b) =>
                ($rank[$a['severity']] ?? 9) <=> ($rank[$b['severity']] ?? 9));
        } else {
            $this->notes[] = 'No GITHUB_TOKEN/GH_TOKEN set — Dependabot alerts skipped '
                . '(a token with security_events scope is required to read them).';
        }

        $result['notes'] = $this->notes;
        return $result;
    }

    /**
     * @param string[] $links
     * @return array{0:string[],1:string[]} [account names, owner/repo names]
     */
    private function parseLinks(array $links): array
    {
        $accounts = [];
        $repos    = [];
        foreach ($links as $link) {
            if (!preg_match('~github\.com/([\w.-]+)(?:/([\w.-]+))?~i', $link, $m)) {
                continue;
            }
            $owner = $m[1];
            $repo  = isset($m[2]) ? preg_replace('/\.git$/', '', $m[2]) : null;
            if ($repo !== null && $repo !== '') {
                $repos[] = "{$owner}/{$repo}";
            } else {
                $accounts[] = $owner;
            }
        }
        return [array_values(array_unique($accounts)), array_values(array_unique($repos))];
    }

    /** @return string[] repo full names, most recently pushed first */
    private function listAccountRepos(string $account): array
    {
        // /users/X/repos works for both users and organizations.
        $repos = $this->getJson("/users/{$account}/repos?sort=pushed&per_page=" . self::MAX_REPOS);
        if ($repos === null) {
            $this->notes[] = "Could not list repositories for GitHub account \"{$account}\".";
            return [];
        }
        return array_values(array_filter(array_map(
            fn(array $r) => (string)($r['full_name'] ?? ''),
            $repos
        )));
    }

    private function getJson(string $path): ?array
    {
        $headers = [
            'Accept: application/vnd.github+json',
            'X-GitHub-Api-Version: 2022-11-28',
        ];
        $token = getenv('GITHUB_TOKEN') ?: getenv('GH_TOKEN');
        if ($token) {
            $headers[] = 'Authorization: Bearer ' . $token;
        }

        $response = $this->http->get(self::API . $path, $headers);
        if ($response === null || $response['status'] >= 400) {
            return null;
        }
        $data = json_decode($response['body'], true);
        return is_array($data) ? $data : null;
    }
}
