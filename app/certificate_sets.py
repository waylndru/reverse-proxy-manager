from pathlib import Path


def normalize_dns_name(value: str) -> str:
    return value.strip().lower().rstrip(".")


def certificate_names(certificate) -> list[str]:
    values = [certificate.domain]
    values.extend(
        item
        for item in (certificate.san_domains or "").split(",")
        if item.strip()
    )
    return list(dict.fromkeys(normalize_dns_name(item) for item in values))


def dns_name_matches(pattern: str, hostname: str) -> bool:
    pattern = normalize_dns_name(pattern)
    hostname = normalize_dns_name(hostname)
    if not pattern.startswith("*."):
        return pattern == hostname
    suffix = pattern[2:]
    if not hostname.endswith(f".{suffix}"):
        return False
    prefix = hostname[: -(len(suffix) + 1)]
    return bool(prefix) and "." not in prefix


def dns_patterns_overlap(left: str, right: str) -> bool:
    left = normalize_dns_name(left)
    right = normalize_dns_name(right)
    if not left.startswith("*.") and not right.startswith("*."):
        return left == right
    if left.startswith("*.") and right.startswith("*."):
        return left == right
    wildcard, exact = (left, right) if left.startswith("*.") else (right, left)
    return dns_name_matches(wildcard, exact)


def validate_certificate_set(
    certificates: list,
    default_certificate_id: int,
    hostnames: list[str],
    *,
    require_files: bool = True,
) -> dict:
    if not certificates:
        raise ValueError("Certificate set must contain at least one certificate")

    certificate_ids = {certificate.id for certificate in certificates}
    if default_certificate_id not in certificate_ids:
        raise ValueError("Default certificate must be part of the certificate set")

    if require_files:
        for certificate in certificates:
            if not certificate.combined_path or not Path(certificate.combined_path).is_file():
                raise ValueError(
                    f"Certificate '{certificate.domain}' has no readable combined PEM file"
                )

    coverage = {
        certificate.id: certificate_names(certificate)
        for certificate in certificates
    }
    conflicts = []
    ordered = sorted(certificates, key=lambda item: item.id)
    for index, certificate in enumerate(ordered):
        for other in ordered[index + 1:]:
            overlaps = sorted({
                left
                for left in coverage[certificate.id]
                for right in coverage[other.id]
                if dns_patterns_overlap(left, right)
            } | {
                right
                for left in coverage[certificate.id]
                for right in coverage[other.id]
                if dns_patterns_overlap(left, right)
            })
            if overlaps:
                conflicts.append({
                    "certificate_id": certificate.id,
                    "certificate_domain": certificate.domain,
                    "other_certificate_id": other.id,
                    "other_certificate_domain": other.domain,
                    "names": overlaps,
                })
    if conflicts:
        first = conflicts[0]
        raise ValueError(
            f"Certificates '{first['certificate_domain']}' and "
            f"'{first['other_certificate_domain']}' overlap for "
            f"{', '.join(first['names'])}"
        )

    hostname_coverage = {}
    for raw_hostname in hostnames:
        hostname = normalize_dns_name(raw_hostname.split(":", 1)[0])
        matches = [
            certificate.id
            for certificate in certificates
            if any(dns_name_matches(pattern, hostname) for pattern in coverage[certificate.id])
        ]
        if not matches:
            raise ValueError(
                f"Host rule '{raw_hostname}' is not covered by any selected certificate"
            )
        hostname_coverage[hostname] = matches[0]

    return {
        "coverage": coverage,
        "hostname_coverage": hostname_coverage,
        "default_certificate_id": default_certificate_id,
    }


def ordered_certificates(certificate_links: list) -> list:
    default_links = [link for link in certificate_links if link.is_default]
    other_links = [link for link in certificate_links if not link.is_default]
    if len(default_links) != 1:
        raise ValueError("Certificate set must have exactly one default certificate")
    return [
        default_links[0].certificate,
        *[
            link.certificate
            for link in sorted(
                other_links,
                key=lambda item: (
                    normalize_dns_name(item.certificate.domain),
                    item.certificate_id,
                ),
            )
        ],
    ]


def ordered_named_set_certificates(certificate_set) -> list:
    certificates = [
        link.certificate
        for link in certificate_set.certificate_links
    ]
    default = next(
        (
            certificate
            for certificate in certificates
            if certificate.id == certificate_set.default_certificate_id
        ),
        None,
    )
    if default is None:
        raise ValueError(
            f"Certificate set '{certificate_set.name}' has no valid default certificate"
        )
    others = sorted(
        (
            certificate
            for certificate in certificates
            if certificate.id != default.id
        ),
        key=lambda item: (normalize_dns_name(item.domain), item.id),
    )
    return [default, *others]
