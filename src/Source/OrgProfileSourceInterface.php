<?php

namespace ThreatIntel\Source;

use ThreatIntel\Model\OrgProfile;

/**
 * Anything that can produce an OrgProfile.
 *
 * Current implementation: MarkdownFileSource (reads ORGDESCRIPTION.md).
 * Planned implementation: DatabaseSource (reads an org_profiles table).
 */
interface OrgProfileSourceInterface
{
    public function load(): OrgProfile;

    /** Human-readable description of where the profile came from (for the report footer). */
    public function describeOrigin(): string;
}
