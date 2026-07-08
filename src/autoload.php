<?php

/**
 * Minimal PSR-4 style autoloader for the ThreatIntel\ namespace.
 * No Composer dependency required.
 */
spl_autoload_register(function (string $class): void {
    $prefix  = 'ThreatIntel\\';
    $baseDir = __DIR__ . '/';

    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $file     = $baseDir . str_replace('\\', '/', $relative) . '.php';

    if (is_file($file)) {
        require $file;
    }
});
