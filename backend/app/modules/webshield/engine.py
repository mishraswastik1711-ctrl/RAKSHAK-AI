import ipaddress
import re
from urllib.parse import urlsplit

from backend.app.schemas.common import AnalysisResponse, ModuleName


SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "ow.ly", "buff.ly",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "click", "country", "gq", "tk", "work"
}


def _normalise_input(value: str) -> str:
    value = value.strip()
    if not value:
        return value
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        return "https://" + value
    return value


def analyze_url(content: str) -> AnalysisResponse:
    candidate = _normalise_input(content)

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"} or not hostname:
            raise ValueError("Unsupported or missing URL host.")

        # Reject whitespace and common malformed hostname characters.
        if any(char.isspace() for char in hostname):
            raise ValueError("Whitespace is not valid in a hostname.")
        if any(char in hostname for char in '<>"{}|^`'):
            raise ValueError("Invalid character in hostname.")

        # Accessing .port can raise ValueError for malformed port values.
        _ = parsed.port
    except ValueError:
        return AnalysisResponse(
            module=ModuleName.WEBSHIELD,
            status="COMPLETED",
            risk_level="REVIEW",
            indicators=["The submitted text could not be parsed as a valid HTTP or HTTPS URL."],
            explanation="The URL format is unclear, so its structure could not be assessed reliably.",
            limitations=[
                "No network request was made.",
                "A format check cannot determine whether a website is malicious."
            ],
            recommended_actions=[
                "Check the address carefully before opening it.",
                "If it claims to be from an organisation, navigate to that organisation's official site independently."
            ],
        )

    host = hostname.lower().rstrip(".")
    indicators: list[str] = []
    score = 0

    if scheme == "http":
        indicators.append("The URL uses HTTP rather than encrypted HTTPS.")
        score += 1

    try:
        ipaddress.ip_address(host)
        indicators.append("The URL uses an IP address instead of a domain name.")
        score += 3
    except ValueError:
        pass

    if host in SHORTENERS:
        indicators.append("The URL uses a link-shortening service, hiding its final destination.")
        score += 2

    if "xn--" in host:
        indicators.append("The domain contains punycode, which can be used for lookalike domain names.")
        score += 2

    if parsed.username is not None or parsed.password is not None:
        indicators.append("The URL contains user-information fields before the host, which can make addresses misleading.")
        score += 3

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        indicators.append("The domain uses a top-level domain that deserves additional scrutiny.")
        score += 1

    if len(host) > 50:
        indicators.append("The hostname is unusually long.")
        score += 1

    if score >= 5:
        risk_level = "SUSPICIOUS"
        explanation = (
            "Several URL-structure warning signs were found. This is not proof "
            "that the destination is malicious; verify it independently."
        )
    elif score >= 2:
        risk_level = "REVIEW"
        explanation = (
            "The URL has one or more features that deserve a closer look before "
            "you open it."
        )
    else:
        risk_level = "LOW_CONCERN"
        explanation = (
            "This structural check found few warning signs. It does not establish "
            "that the website is safe."
        )

    actions = [
        "Do not enter passwords, payment details or one-time codes unless you have independently verified the site.",
        "Compare the domain carefully with the organisation's official website.",
        "When in doubt, open the official app or type the known website address yourself.",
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
        ],
        recommended_actions=actions,
    )

