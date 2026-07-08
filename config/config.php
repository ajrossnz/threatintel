<?php

/**
 * Feed and behavior configuration for the threat intelligence report
 * generator. Every feed lists one or more candidate URLs — the first URL
 * that fetches and parses as RSS/Atom is used, so a publisher moving their
 * feed does not break report generation.
 */
return [

    // How far back "recent" reaches, in days. Items newer than
    // 'current_window_days' are treated as up-to-the-minute/current.
    'lookback_days'       => 90,
    'current_window_days' => 14,

    // Global, reputable security press followed regardless of region.
    'global_feeds' => [
        [
            'name' => 'The Hacker News',
            'urls' => ['https://feeds.feedburner.com/TheHackersNews'],
        ],
        [
            'name' => 'Krebs on Security',
            'urls' => ['https://krebsonsecurity.com/feed/'],
        ],
        [
            'name' => 'BleepingComputer',
            'urls' => ['https://www.bleepingcomputer.com/feed/'],
        ],
        [
            'name' => 'SANS Internet Storm Center',
            'urls' => [
                'https://isc.sans.edu/rssfeed_full.xml',
                'https://isc.sans.edu/rssfeed.xml',
            ],
        ],
        [
            'name' => 'SecurityWeek',
            'urls' => ['https://www.securityweek.com/feed/'],
        ],
    ],

    // Regional/government feeds, selected by the Region section of the org
    // description. Keys are matched case-insensitively against the region
    // text, so "New Zealand", "NZ" and "Aotearoa New Zealand" all resolve.
    'regions' => [
        'new zealand' => [
            'aliases' => ['nz', 'aotearoa'],
            'label'   => 'New Zealand',
            'note'    => 'Government context: NCSC NZ (which incorporates CERT NZ) publishes '
                       . 'advisories and alerts for New Zealand organisations; critical '
                       . 'infrastructure operators should also track GCSB/NCSC reporting.',
            'feeds'   => [
                [
                    'name'     => 'NCSC NZ / CERT NZ Advisories',
                    'regional' => true,
                    'urls'     => [
                        'https://www.ncsc.govt.nz/feed/',
                        'https://www.ncsc.govt.nz/advisories/feed/',
                        'https://www.cert.govt.nz/feed/',
                        'https://www.cert.govt.nz/individuals/alerts/feed/',
                    ],
                ],
            ],
        ],
        'australia' => [
            'aliases' => ['au', 'aus'],
            'label'   => 'Australia',
            'note'    => 'Government context: the Australian Signals Directorate\'s ACSC '
                       . '(cyber.gov.au) publishes alerts and advisories; the Essential Eight '
                       . 'is the baseline mitigation framework.',
            'feeds'   => [
                [
                    'name'     => 'ACSC Alerts & Advisories',
                    'regional' => true,
                    'urls'     => [
                        'https://www.cyber.gov.au/rss/alerts',
                        'https://www.cyber.gov.au/rss/advisories',
                        'https://www.cyber.gov.au/acsc/view-all-content/alerts/rss',
                    ],
                ],
            ],
        ],
        'united states' => [
            'aliases' => ['us', 'usa', 'america', 'united states of america'],
            'label'   => 'United States',
            'note'    => 'Government context: CISA publishes advisories and the Known '
                       . 'Exploited Vulnerabilities catalog; sector ISACs provide '
                       . 'industry-specific sharing.',
            'feeds'   => [
                [
                    'name'     => 'CISA Cybersecurity Advisories',
                    'regional' => true,
                    'urls'     => [
                        'https://www.cisa.gov/cybersecurity-advisories/all.xml',
                        'https://www.cisa.gov/uscert/ncas/alerts.xml',
                    ],
                ],
            ],
        ],
        'united kingdom' => [
            'aliases' => ['uk', 'britain', 'great britain', 'england', 'scotland', 'wales'],
            'label'   => 'United Kingdom',
            'note'    => 'Government context: NCSC UK publishes reports, advisories and the '
                       . 'Cyber Essentials baseline; regulated sectors should track '
                       . 'ICO/FCA guidance as applicable.',
            'feeds'   => [
                [
                    'name'     => 'NCSC UK Reports & Advisories',
                    'regional' => true,
                    'urls'     => [
                        'https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml',
                        'https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml',
                    ],
                ],
            ],
        ],
        'canada' => [
            'aliases' => ['ca'],
            'label'   => 'Canada',
            'note'    => 'Government context: the Canadian Centre for Cyber Security '
                       . '(cyber.gc.ca) publishes alerts and advisories for Canadian '
                       . 'organizations.',
            'feeds'   => [
                [
                    'name'     => 'Canadian Centre for Cyber Security Alerts',
                    'regional' => true,
                    'urls'     => [
                        'https://www.cyber.gc.ca/webservice/en/rss/alerts',
                        'https://cyber.gc.ca/webservice/en/rss/alerts',
                    ],
                ],
            ],
        ],
        'europe' => [
            'aliases' => ['eu', 'european union'],
            'label'   => 'Europe',
            'note'    => 'Government context: ENISA provides EU-level threat reporting; '
                       . 'national CERTs and NIS2/GDPR obligations apply per member state.',
            'feeds'   => [
                [
                    'name'     => 'ENISA News',
                    'regional' => true,
                    'urls'     => [
                        'https://www.enisa.europa.eu/media/news-items/news-wires/RSS',
                        'https://www.enisa.europa.eu/rss.xml',
                    ],
                ],
            ],
        ],
    ],
];
