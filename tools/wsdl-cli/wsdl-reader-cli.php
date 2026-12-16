<?php

/**
 * wsdl-reader-cli: list a WSDL's services and SOAP operations for praman (PRD T2.2).
 *
 * Usage: wsdl-reader-cli <file.wsdl>
 *
 * Output (stdout):
 *   {"services": [{"name": "...", "address": "https://host/path",
 *                  "operations": [{"name": "GetBalance", "soap_action": "urn:..."}]}]}
 *
 * Uses php-soap/wsdl-reader (locked stack). The loader only reads local files:
 * remote <import>/<xsd:import> locations are refused, so parsing a WSDL can
 * never make praman contact another host.
 */

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Soap\Wsdl\Loader\FlatteningLoader;
use Soap\Wsdl\Loader\WsdlLoader;
use Soap\WsdlReader\Metadata\Wsdl1MetadataProvider;
use Soap\WsdlReader\Wsdl1Reader;

final class LocalOnlyLoader implements WsdlLoader
{
    public function __invoke(string $location): string
    {
        if (preg_match('#^[a-z][a-z0-9+.-]*://#i', $location) === 1 && !str_starts_with($location, 'file://')) {
            throw new RuntimeException("refusing to load remote WSDL resource: {$location}");
        }
        $path = str_starts_with($location, 'file://') ? substr($location, 7) : $location;
        $content = @file_get_contents($path);
        if ($content === false) {
            throw new RuntimeException("cannot read WSDL resource: {$path}");
        }
        return $content;
    }
}

/** Unwrap a psl Option (or a plain value) into a string. */
function opt(mixed $value): string
{
    if (is_object($value) && method_exists($value, 'unwrapOr')) {
        $value = $value->unwrapOr('');
    }
    return is_scalar($value) ? (string) $value : '';
}

if ($argc !== 2 || !is_file($argv[1])) {
    fwrite(STDERR, "usage: wsdl-reader-cli <file.wsdl>\n");
    exit(2);
}

try {
    $wsdl = (new Wsdl1Reader(new FlatteningLoader(new LocalOnlyLoader())))(realpath($argv[1]));
    $metadata = (new Wsdl1MetadataProvider($wsdl))->getMetadata();
} catch (Throwable $e) {
    fwrite(STDERR, 'wsdl-reader failed: ' . $e->getMessage() . "\n");
    exit(1);
}

$services = [];
foreach ($metadata->getMethods() as $method) {
    $meta = $method->getMeta();
    $address = opt($meta->location());
    $key = $address !== '' ? $address : '(no address)';
    $services[$key] ??= [
        'name' => pathinfo($argv[1], PATHINFO_FILENAME),
        'address' => $address,
        'operations' => [],
    ];
    $services[$key]['operations'][] = [
        'name' => $method->getName(),
        'soap_action' => opt($meta->action()),
    ];
}

echo json_encode(['services' => array_values($services)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), "\n";
