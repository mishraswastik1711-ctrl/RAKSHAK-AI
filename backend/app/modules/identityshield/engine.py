
import re

from backend.app.schemas.common import AnalysisResponse, ModuleName


MAX_INPUT_LENGTH = 10000

NEGATION_PATTERN = re.compile(
    r"\b(?:not|never|don't|dont|doesn't|doesnt|didn't|didnt|"
    r"isn't|isnt|aren't|arent|wasn't|wasnt|"
    r"no one|nobody|without|avoid|refuse to)\b",
    re.IGNORECASE,
)

PATTERNS = [
    (
        [
            r"\bpretending to be\b",
            r"\bimpersonating\b",
            r"\bfake account\b",
            r"\bposing as\b",
            r"\bsomeone created an account in my name\b",
            r"\baccount created using my name\b",
            r"\busing my identity\b",
            r"\busing my photos\b",
            r"\busing my picture\b",
            r"\bcloned my profile\b",
            r"\bduplicate profile\b",
            r"\bidentity theft\b",
            r"\bprofile clone\b",
        ],
        "Possible impersonation or fake-account indicators.",
        3,
    ),
    (
        [
            r"\b(?:send|share|tell|give|provide|forward)\s+"
            r"(?:me\s+)?(?:your\s+)?"
            r"(?:otp|one.time password|verification code|"
            r"login code|security code)\b",
            r"\b(?:otp|verification code|login code)\s+"
            r"(?:is required|is needed|required)\b",
            r"\benter\s+(?:your\s+)?(?:otp|verification code|"
            r"one.time password)\b",
            r"\b(?:asking|asked)\s+(?:me\s+)?to\s+share\s+"
            r"(?:my\s+|your\s+)?(?:otp|verification code|login code)\b",
        ],
        "Request for a sensitive verification or login code.",
        3,
    ),
    (
        [
            r"\b(?:send|share|provide|reveal|tell)\s+"
            r"(?:me\s+)?(?:your\s+|my\s+)?password\b",
            r"\bprovide\s+(?:your\s+)?login details\b",
            r"\benter\s+(?:your\s+)?credentials\b",
            r"\basking\s+(?:me\s+)?for\s+(?:my\s+|your\s+)?password\b",
            r"\brequest(?:ing|ed)?\s+(?:my\s+|your\s+)?"
            r"(?:password|login credentials)\b",
            r"\basked\s+me\s+to\s+share\s+"
            r"(?:my\s+|your\s+)?password\b",
            r"\basked\s+me\s+to\s+send\s+"
            r"(?:my\s+|your\s+)?password\b",
        ],
        "Request for passwords or login credentials.",
        3,
    ),
    (
        [
            r"\baccount will be suspended\b",
            r"\baccount will be blocked\b",
            r"\baccount has been suspended\b",
            r"\baccount has been blocked\b",
            r"\bverify your account immediately\b",
            r"\burgent account recovery\b",
            r"\baccount will be deleted\b",
            r"\baccount access will be removed\b",
            r"\baccount verification required\b",
        ],
        "Urgent account-verification or account-threat language.",
        2,
    ),
    (
        [
            r"\bunofficial support\b",
            r"\bfake customer care\b",
            r"\bclaiming to be support\b",
            r"\bpretending to be bank staff\b",
            r"\bfake bank representative\b",
            r"\bimpersonating customer support\b",
            r"\bfake technical support\b",
            r"\bpretending to be customer service\b",
            r"\bclaiming to be from (?:the )?bank\b",
        ],
        "Possible misleading customer-support or staff identity claim.",
        2,
    ),
    (
        [
            r"\bclick this link to recover\b",
            r"\brecover your account here\b",
            r"\bconfirm your identity through this link\b",
            r"\bverify your identity using this link\b",
            r"\baccount recovery link\b",
            r"\breset your account through this link\b",
            r"\brestore your account by clicking\b",
        ],
        "Account-recovery link or identity-confirmation request.",
        2,
    ),
    (
        [
            r"\bsomeone accessed my account\b",
            r"\bunauthorised login\b",
            r"\bunauthorized login\b",
            r"\bunknown device logged in\b",
            r"\bsomeone changed my password\b",
            r"\bmy account was taken over\b",
            r"\baccount takeover\b",
            r"\bsomeone logged into my account\b",
            r"\bsuspicious login activity\b",
        ],
        "Possible unauthorised account-access or takeover indicators.",
        3,
    ),
    (
        [
            r"\b(?:send|share|provide)\s+"
            r"(?:your\s+|my\s+)?"
            r"(?:identity document|government id|passport|"
            r"national id|personal identity details)\b",
            r"\basking for (?:my |your )?"
            r"(?:identity document|passport|government id)\b",
            r"\basked me to send (?:my )?"
            r"(?:passport|government id|national id|identity document)\b",
            r"\basked me for (?:my )?"
            r"(?:passport|government id|national id|identity document)\b",
        ],
        "Request for sensitive personal identity information.",
        2,
    ),
]


def _has_unnegated_match(text: str, pattern: str) -> bool:
    for match in re.finditer(pattern, text, re.IGNORECASE):
        preceding_text = text[max(0, match.start() - 45):match.start()]

        if NEGATION_PATTERN.search(preceding_text):
            continue

        return True

    return False


def _result(
    risk: str,
    indicators: list[str],
    explanation: str,
    actions: list[str] | None = None,
) -> AnalysisResponse:
    return AnalysisResponse(
        module=ModuleName.IDENTITYSHIELD,
        status="COMPLETED",
        risk_level=risk,
        confidence=None,
        indicators=indicators,
        explanation=explanation,
        limitations=[
            "This is a preliminary rule-based text analysis, not identity verification.",
            "No accounts, profiles, devices, websites, or external databases were checked.",
            "A risk result is an indicator, not proof of impersonation or fraud.",
            "The analysis cannot determine who controls an account or whether a reported event is genuine.",
            "Do not submit passwords, OTPs, recovery codes, or sensitive identity numbers.",
        ],
        recommended_actions=actions or [
            "Never share passwords, OTPs, or account recovery codes.",
            "Verify unexpected requests using an independently obtained official contact.",
            "Review account login activity and security settings if concerned.",
            "Report suspected impersonation through the platform's official reporting process.",
        ],
    )


def analyze_identity(content: str) -> AnalysisResponse:
    if not isinstance(content, str):
        return _result(
            "REVIEW",
            ["The submitted content must be text."],
            "The content could not be analysed because it was not a text value.",
        )

    text = content.strip()

    if not text:
        return _result(
            "REVIEW",
            ["No content was provided for identity-risk analysis."],
            "There is not enough information to perform an assessment.",
        )

    if len(text) > MAX_INPUT_LENGTH:
        return _result(
            "REVIEW",
            ["The submitted content exceeds the analysis length limit."],
            "The content is too long to assess reliably.",
        )

    normalized = re.sub(r"\s+", " ", text).lower()

    indicators: list[str] = []
    score = 0

    for patterns, message, weight in PATTERNS:
        if any(
            _has_unnegated_match(normalized, pattern)
            for pattern in patterns
        ):
            indicators.append(message)
            score += weight

    if score >= 6:
        risk = "SUSPICIOUS"
        explanation = (
            "Multiple identity or account-security warning signs were detected. "
            "Verify the source through an independently trusted channel. "
            "This result is not proof of fraud."
        )
    elif score >= 2:
        risk = "REVIEW"
        explanation = (
            "Some identity or account-security warning signs were detected. "
            "Review the request or reported activity before taking action."
        )
    else:
        risk = "LOW_CONCERN"
        explanation = (
            "No configured identity-risk patterns were detected. "
            "This does not establish that the content is genuine or safe."
        )

    if not indicators:
        indicators.append(
            "No configured identity-risk indicators were detected."
        )

    return _result(risk, indicators, explanation)
