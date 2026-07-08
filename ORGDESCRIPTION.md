# Organization Description

<!--
  Fill this file in for the organization you want a threat intelligence
  report for, then run:  php generate-report.php

  - Keep the "## " headings as they are; edit the content underneath them.
  - HTML comments like this one are instructions and are ignored by the tool.
  - Every section is optional except Company Name, but the more you provide,
    the more targeted the report becomes.
-->

## Company Name

<!-- The organization's trading name. -->
Example Widgets Ltd

## Region

<!--
  The country the organization operates in. This selects which government
  security feeds are included (e.g. "New Zealand" pulls NCSC NZ / CERT NZ
  advisories; "United States" pulls CISA; "Australia" pulls ACSC;
  "United Kingdom" pulls NCSC UK; "Canada" and "Europe" are also supported).
-->
New Zealand

## Websites

<!-- The organization's public web presence, one URL per line. -->
- https://www.example.co.nz
- https://shop.example.co.nz

## GitHub

<!--
  Optional but powerful: link the organization's GitHub account and/or
  individual repositories. The tool will analyze what kind of software the
  organization builds (languages, topics) to sharpen the threat relevance,
  and — if you export a GITHUB_TOKEN with security_events scope — it will
  also pull open Dependabot dependency alerts into the report.
-->
- https://github.com/example-org

## Industry / Sector

<!-- e.g. "Retail / e-commerce", "Healthcare", "SaaS — developer tooling". -->
Retail / e-commerce

## Company Size

<!-- Headcount and/or revenue; helps calibrate the threat model. -->
~85 staff, NZ$30M annual revenue

## Products & Services

<!--
  What the organization makes and sells, who its customers are, and anything
  attackers might target (payment flows, customer PII, IP, uptime-critical
  services, industrial systems, etc.).
-->
Online and in-store retail of specialty widgets. Operates an e-commerce
platform handling card payments (via a hosted payment gateway) and holds
customer contact details and order history for ~200,000 customers.

## Technologies

<!--
  The technology stack, one item per line: languages, frameworks, cloud
  providers, SaaS platforms, network/security appliances, ERP/CRM systems.
  This drives the vulnerability matching (CISA KEV, NVD), so be specific —
  include vendor names (e.g. "Fortinet FortiGate", "Microsoft 365",
  "VMware ESXi") rather than just categories.
-->
- PHP 8 (Laravel)
- MySQL
- AWS (EC2, S3, RDS)
- Microsoft 365
- Fortinet FortiGate firewall
- Shopify (secondary storefront)

## Compliance & Regulatory

<!-- e.g. PCI DSS SAQ-A, NZ Privacy Act 2020, GDPR (EU customers), ISO 27001. -->
PCI DSS (SAQ-A), NZ Privacy Act 2020

## Additional Context

<!--
  Anything else that shapes the threat model: remote-work setup, outsourced
  IT/MSP, recent incidents, upcoming launches or M&A, high-profile staff,
  operational hours/peak seasons, third-party integrations, etc.
-->
IT is managed by a small internal team plus an external MSP. Peak trading is
November–January. Warehouse systems integrate with a third-party logistics
provider via API.
