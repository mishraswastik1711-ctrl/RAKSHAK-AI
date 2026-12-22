import re

from backend.app.schemas.common import AnalysisResponse, ModuleName


RULES = [
    (
        "urgent_language",
        re.compile(r"\b(urgent|immediately|act now|within \d+ minutes|account will be blocked)\b", re.I),
        "The message uses urgency or pressure to push a quick decision.",
        2,
    ),
    (
        "credential_request",
        re.compile(r"\b(password| passcode|login details| PIN| CVV| OTP|one[- ]time password)\b", re.I),
        "The message refers to passwords, PINs, CVVs or one-time codes.",
        4,
    ),
    (
        "payment_request",
        re.compile(r"\b(send money|transfer money|pay now|make a payment|upi|bank transfer)\b", re.I),
        "The message asks for a payment or money transfer.",
        2,
    ),
    (
        "prize_or_reward",
        re.compile(r"\b(you have won|winner|claim your prize|free gift|lottery)\b", re.I),
        "The message makes an unexpected prize or reward claim.",
        2,
    ),
    (
        "impersonation_language",
        re.compile(r"\b(official support|customer care|bank officer|police officer|government department)\b", re.I),
        "The sender appears to invoke an official organisation or support role.",
        1,
    ),
]

URL_PATTERN = re.compile(r"https?://[^\s<>\]\[\"']+", re.I)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"
}


def _url_indicators(text: str) -> list[tuple[str, int]]:
    findings = []
    for raw_url in URL_PATTERN.findall(text):
        candidate = raw_url.rstrip(".,;:!?)]}")
        host_match = re.match(r"https?://([^/:?#]+)", candidate, re.I)
        if not host_match:
            continue

        host = host_match.group(1).lower()
        if host.startswith("xn--") or ".xn--" in host:
            findings.append((
                "The URL contains an internationalised/punycode domain; verify the domain carefully.",
                2,
            ))
        if host in SHORTENERS:
            findings.append((
                "The URL uses a link-shortening service, so its final destination is not visible here.",
                2,
            ))
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            findings.append((
                "The URL uses a numeric IP address instead of a familiar domain name.",
                3,
            ))
    return findings


def analyze_message(content: str) -> AnalysisResponse:
    indicators: list[str] = []
    score = 0

    for _name, pattern, explanation, weight in RULES:
        if pattern.search(content):
            indicators.append(explanation)
            score += weight

    for explanation, weight in _url_indicators(content):
        indicators.append(explanation)
        score += weight

    if score >= 6:
        risk_level = "SUSPICIOUS"
        explanation = (
            "Several warning signs were found. Treat the message cautiously and "
            "verify the request through an independently obtained official channel."
        )
        actions = [
            "Do not share passwords, PINs, CVVs or one-time codes.",
            "Do not send money based only on this message.",
            "Contact the organisation using its official app, website or a known phone number.",
            "If you already shared sensitive information, contact your bank or service provider promptly.",
        ]
    elif score >= 2:
        risk_level = "REVIEW"
        explanation = (
            "One or more warning signs were found. The message needs independent "
            "verification before you act."
        )
        actions = [
            "Pause before clicking links, replying or making payments.",
            "Verify the sender and request through a separate trusted channel.",
            "Never share passwords, PINs, CVVs or one-time codes.",
        ]
    else:
        risk_level = "LOW_CONCERN"
        explanation = (
            "This basic check did not find the warning patterns it looks for. "
            "That does not prove the message is safe."
        )
        actions = [
            "Check the sender and context independently if anything feels unusual.",
            "Do not share passwords, PINs, CVVs or one-time codes.",
        ]

    return AnalysisResponse(
        module=ModuleName.SCAMSHIELD,
        status="COMPLETED",
        risk_level=risk_level,
        confidence=None,
        indicators=indicators,
        explanation=explanation,
        limitations=[
            "This is a preliminary rule-based check, not an AI verdict.",
            "The message and any URLs are not opened or checked against live threat databases.",
            "A low-concern result does not guarantee safety; new or subtle scams may be missed.",
        ],
        recommended_actions=actions,
    )
