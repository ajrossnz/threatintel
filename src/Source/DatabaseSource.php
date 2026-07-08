<?php

namespace ThreatIntel\Source;

use PDO;
use RuntimeException;
use ThreatIntel\Model\OrgProfile;

/**
 * FUTURE: load the organization description from a database table instead of
 * ORGDESCRIPTION.md.
 *
 * The seam is already in place: OrgProfile::fromArray() accepts exactly the
 * shape a row from a table like the one below would have, and everything
 * downstream (collectors, scorer, report generator) only ever sees an
 * OrgProfile — it does not care where the profile came from.
 *
 *   CREATE TABLE org_profiles (
 *       id                 INTEGER PRIMARY KEY,
 *       name               TEXT NOT NULL,
 *       region             TEXT,
 *       websites           TEXT,   -- newline separated
 *       github_links       TEXT,   -- newline separated
 *       industry           TEXT,
 *       company_size       TEXT,
 *       products_services  TEXT,
 *       technologies       TEXT,   -- newline separated
 *       compliance         TEXT,
 *       additional_context TEXT
 *   );
 *
 * Select this source with: php generate-report.php --source database --org-id 1
 */
class DatabaseSource implements OrgProfileSourceInterface
{
    public function __construct(
        private readonly ?PDO $pdo,
        private readonly int $orgId,
        private readonly string $table = 'org_profiles',
    ) {
    }

    public function describeOrigin(): string
    {
        return sprintf('Database table %s, org id %d', $this->table, $this->orgId);
    }

    public function load(): OrgProfile
    {
        if ($this->pdo === null) {
            throw new RuntimeException(
                'The database source is not configured yet. This is a planned feature: ' .
                'provide a PDO connection (e.g. via a THREATINTEL_DSN environment variable) ' .
                'and a row in the org_profiles table. For now, use the default markdown ' .
                'source (ORGDESCRIPTION.md).'
            );
        }

        $stmt = $this->pdo->prepare(
            "SELECT * FROM {$this->table} WHERE id = :id"
        );
        $stmt->execute([':id' => $this->orgId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($row === false) {
            throw new RuntimeException("No organization with id {$this->orgId} in {$this->table}.");
        }

        return OrgProfile::fromArray($row);
    }
}
