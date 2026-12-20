"""Package URL handling: canonical form, OSV ecosystem names and per-ecosystem names.

purl spec: https://github.com/package-url/purl-spec. OSV ecosystem names:
https://ossf.github.io/osv-schema/#affectedpackage-field.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from packageurl import PackageURL

from vuln.models import Component

# purl type -> OSV ecosystem name [STANDARD]
OSV_ECOSYSTEM: dict[str, str] = {
    "npm": "npm",
    "pypi": "PyPI",
    "maven": "Maven",
    "golang": "Go",
    "cargo": "crates.io",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "composer": "Packagist",
    "hex": "Hex",
    "pub": "Pub",
    "github": "GitHub Actions",
    "deb": "Debian",
    "apk": "Alpine",
    "rpm": "Red Hat",
}

OS_PACKAGE_TYPES = frozenset({"deb", "rpm", "apk"})

_PEP503 = re.compile(r"[-_.]+")


@dataclass(frozen=True)
class ParsedPurl:
    type: str
    namespace: str | None
    name: str
    version: str | None
    qualifiers: dict[str, str]

    @property
    def ecosystem(self) -> str | None:
        return OSV_ECOSYSTEM.get(self.type)

    @property
    def package_name(self) -> str:
        """The name as the ecosystem (and OSV) spells it."""
        return package_name(self.type, self.namespace, self.name)

    @property
    def is_os_package(self) -> bool:
        return self.type in OS_PACKAGE_TYPES


def parse(purl: str) -> ParsedPurl:
    """Parse a purl; raises ``ValueError`` for malformed input."""
    p = PackageURL.from_string(purl.strip())
    qualifiers = p.qualifiers if isinstance(p.qualifiers, dict) else {}
    return ParsedPurl(
        type=p.type,
        namespace=p.namespace or None,
        name=p.name,
        version=p.version or None,
        qualifiers={str(k): str(v) for k, v in qualifiers.items()},
    )


def canonical(purl: str) -> str:
    """``pkg:type/namespace/name@version`` without qualifiers or subpath; type lower-cased."""
    p = parse(purl)
    return PackageURL(
        type=p.type, namespace=p.namespace, name=p.name, version=p.version
    ).to_string()


def package_name(purl_type: str, namespace: str | None, name: str) -> str:
    if purl_type == "pypi":
        return normalise_name("PyPI", name)
    if purl_type == "npm":
        return f"{namespace}/{name}" if namespace else name
    if purl_type == "maven":
        return f"{namespace}:{name}" if namespace else name
    if purl_type in {"golang", "github"}:
        return f"{namespace}/{name}" if namespace else name
    return f"{namespace}/{name}" if namespace and purl_type == "composer" else name


def normalise_name(ecosystem: str, name: str) -> str:
    """Name equality rules per ecosystem: PEP 503 for PyPI, case-insensitive npm/crates."""
    if ecosystem == "PyPI":
        return _PEP503.sub("-", name).lower()
    if ecosystem in {"npm", "crates.io", "NuGet", "Packagist"}:
        return name.lower()
    return name


def component_from_purl(
    purl: str, *, licenses: tuple[str, ...] = (), name: str | None = None
) -> Component:
    p = parse(purl)
    return Component(
        name=name or p.package_name,
        version=p.version,
        purl=canonical(purl),
        ecosystem=p.ecosystem,
        licenses=licenses,
    )
