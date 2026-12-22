
import ipaddress
import re
from urllib.parse import urlsplit, unquote

from backend.app.schemas.common import AnalysisResponse, ModuleName


SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "ow.ly", "buff.ly",
    "rebrand.ly", "tiny.cc", "soo.gd",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "click", "country", "gq", "tk",
    "work", "top", "xyz",
}

BRAND_NAMES = {
    "google", "microsoft", "apple", "paypal",
    "amazon", "facebook", "instagram", "netflix",
    "whatsapp", "telegram", "github", "binance",
}

URL_LIMIT = 4096


def _normalise_input(value: str) -> str:
    value = value.strip()

    if not value:
        return value

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        return "https://" + value

    return value


def _invalid_response() -> AnalysisResponse:
    return AnalysisResponse(
        module=ModuleName.WEBSHIELD,
        status="COMPLETED",
        risk_level="REVIEW",
        indicators=[
            "The submitted text could not be parsed as a valid HTTP or HTTPS URL."
        ],
        explanation=(
            "The URL format is unclear, so its structure could not "
            "be assessed reliably."
        ),
        limitations=[
            "No network request was made.",
            "A format check cannot determine whether a website is malicious.",
        ],
        recommended_actions=[
            "Check the address carefully before opening it.",
            "Navigate independently to an organisation's official website "
            "rather than following an unexpected link.",
        ],
    )


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False

    if host.endswith("."):
        host = host[:-1]

    if not host:
        return False

    try:
        encoded = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return False

    if len(encoded) > 253:
        return False

    labels = encoded.split(".")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-zA-Z0-9-]+", label)
        ):
            return False

    return True


def _brand_impersonation(host: str) -> list[str]:
    findings = []

    labels = host.split(".")

    # Exclude the public suffix candidate and inspect remaining labels.
    domain_labels = labels[:-1]

    for brand in BRAND_NAMES:
        for label in domain_labels:
            if label == brand:
                continue

            # A brand appearing as part of a longer label is a review
            # signal, not proof of impersonation.
            if brand in label:
                findings.append(
                    f"The hostname contains the brand name '{brand}' "
                    "inside a different domain label. Verify the actual domain owner."
                )
                return findings

    # Detect brand-like subdomains where the registered domain is different.
    for brand in BRAND_NAMES:
        if brand in labels[:-2]:
            findings.append(
                f"The hostname uses '{brand}' in a subdomain rather than "
                "necessarily in the registered domain."
            )
            return findings

    return findings


def analyze_url(content: str) -> AnalysisResponse:
    if not isinstance(content, str) or len(content) > URL_LIMIT:
        return _invalid_response()

    candidate = _normalise_input(content)

    try:
        parsed = urlsplit(candidate)

        hostname = parsed.hostname
        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"} or not hostname:
            raise ValueError("Unsupported or missing URL host.")

        if any(char.isspace() for char in candidate):
            raise ValueError("Whitespace is not valid in a URL.")

        if any(char in hostname for char in '<>"{}|^`'):
            raise ValueError("Invalid hostname character.")

        if not _is_ip_address(hostname) and not _valid_hostname(hostname):
            raise ValueError("Invalid hostname structure.")

        # Trigger validation for malformed ports.
        _ = parsed.port

    except (ValueError, UnicodeError):
        return _invalid_response()

    host = hostname.lower().rstrip(".")
    indicators: list[str] = []
    score = 0

    if scheme == "http":
        indicators.append(
            "The URL uses HTTP rather than encrypted HTTPS."
        )
        score += 1

    if _is_ip_address(host):
        indicators.append(
            "The URL uses an IP address instead of a conventional domain name."
        )
        score += 3

    if host in SHORTENERS:
        indicators.append(
            "The URL uses a link-shortening service, hiding its final destination."
        )
        score += 2

    if "xn--" in host:
        indicators.append(
            "The domain contains punycode. Check for possible international "
            "character lookalikes."
        )
        score += 2

    try:
        unicode_host = host.encode("ascii").decode("idna")

        if unicode_host != host:
            indicators.append(
                "The hostname contains internationalized characters. "
                "Verify the spelling carefully."
            )
            score += 1
    except (UnicodeError, ValueError):
        pass

    if parsed.username is not None or parsed.password is not None:
        indicators.append(
            "The URL contains user-information fields before the host, "
            "which can make addresses misleading."
        )
        score += 3

    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    if tld in SUSPICIOUS_TLDS:
        indicators.append(
            "The domain uses a top-level domain that deserves additional scrutiny."
        )
        score += 1

    if len(host) > 50:
        indicators.append(
            "The hostname is unusually long."
        )
        score += 1

    if host.count(".") >= 4:
        indicators.append(
            "The hostname contains many subdomain levels. "
            "Check which domain is actually registered."
        )
        score += 1

    if re.search(r"%[0-9a-fA-F]{2}", host):
        indicators.append(
            "The hostname contains percent-encoded characters."
        )
        score += 2

    if re.search(r"(login|verify|secure|account|update)[-0-9]", host):
        indicators.append(
            "The hostname contains account-related wording. "
            "Verify that it belongs to the claimed organisation."
        )
        score += 1

    brand_findings = _brand_impersonation(host)

    if brand_findings:
        indicators.extend(brand_findings)
        score += 2

    decoded_path = unquote(parsed.path)

    if re.search(
        r"(?:%2f|%5c|%40)",
        parsed.path,
        flags=re.IGNORECASE,
    ):
        indicators.append(
            "The URL path contains encoded separator or special characters."
        )
        score += 1

    if not indicators:
        indicators.append(
            "No configured URL-structure warning signs were detected."
        )

    if score >= 5:
        risk_level = "SUSPICIOUS"
        explanation = (
            "Several URL-structure warning signs were found. "
            "This is not proof that the destination is malicious."
        )
    elif score >= 2:
        risk_level = "REVIEW"
        explanation = (
            "The URL has features that deserve closer inspection "
            "before opening it."
        )
    else:
        risk_level = "LOW_CONCERN"
        explanation = (
            "This structural check found few warning signs. "
            "It does not establish that the website is safe."
        )

    actions = [
        "Do not enter passwords, payment details or one-time codes "
        "unless you have independently verified the site.",
        "Compare the registered domain carefully with the organisation's "
        "official website.",
        "When in doubt, open the official app or type the known website "
        "address yourself.",
    ]

    return AnalysisResponse(
        module=ModuleName.WEBSHIELD,
        status="COMPLETED",
        risk_level=risk_level,
        confidence=None,
        indicators=indicators,
        explanation=explanation,
        limitations=[
            "The URL was analysed locally; no website was opened or contacted.",
            "This check does not use live threat-intelligence or reputation databases.",
            "A low-concern result does not guarantee that a URL or website is safe.",
            "URL structure alone cannot confirm ownership, page content or malicious behaviour.",
            "Brand-name matching can produce false positives and is not proof of impersonation.",
        ],
        recommended_actions=actions,
    )
