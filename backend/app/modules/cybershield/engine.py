import re

from backend.app.schemas.common import AnalysisResponse, ModuleName


PATTERNS = [
    (
        "direct harassment",
        re.compile(r"\b(?:you are|you're)\s+(?:worthless|pathetic|disgusting|stupid|useless)\b|\b(?:shut up| nobody likes you|everyone hates you)\b", re.I),
        2,
        "The text contains insulting or degrading language.",
    ),
    (
        "threatening language",
        re.compile(r"\b(?:i will|i'll|we will|we'll)\s+(?:hurt|harm|attack|find you|come after you)\b|\byou(?:'ll| will)\s+regret\s+this\b", re.I),
        4,
        "The text contains language that may be perceived as a threat.",
    ),
    (
        "coercion or intimidation",
        re.compile(r"\b(?:do this or else|if you don't.{0,40}(?:regret|pay|expose)|you have no choice|i'll make you)\b", re.I),
        3,
        "The text may use pressure or intimidation to influence someone's actions.",
    ),
    (
        "privacy or exposure pressure",
        re.compile(r"\b(?:leak|post|publish|share)\b.{0,50}\b(?:your photos|your messages|your address|your private information|your secrets)\b", re.I),
        3,
        "The text may threaten to expose private information.",
    ),
    (
        "repeated unwanted contact",
        re.compile(r"\b(?:stop contacting me|leave me alone|do not contact me|don't contact me)\b", re.I),
        1,
        "The message expresses a boundary against further contact. Context is needed to determine whether it is being respected.",
    ),
    (
        "identity-based abuse",
        re.compile(r"\b(?:because of your race|because of your religion|because you're disabled|slur|go back to where you came from)\b", re.I),
        3,
        "The text may contain identity-targeted abusive language.",
    ),
]


def analyze_interaction(content: str) -> AnalysisResponse:
    """Analyze text voluntarily submitted by a user for potential online abuse indicators."""
    text = (content or "").strip()
    if not text:
        return AnalysisResponse(
            module=ModuleName.CYBERSHIELD,
            status="COMPLETED",
            risk_level="REVIEW",
            indicators=["No message text was supplied."],
            explanation="There is not enough text to assess the interaction.",
            limitations=["No conversation history or sender identity was examined."],
            recommended_actions=["Provide the relevant message text without passwords, one-time codes, or private identifying information."],
        )

    indicators = []
    score = 0
    for label, pattern, weight, explanation in PATTERNS:
        if pattern.search(text):
            indicators.append(f"{label}: {explanation}")
            score += weight

    if len(text) > 5000:
        indicators.append("Only the submitted text is assessed; longer conversation context may be important.")

    if score >= 6:
        risk = "SUSPICIOUS"
    elif score >= 2:
        risk = "REVIEW"
    else:
        risk = "LOW_CONCERN"

    if not indicators:
        indicators.append("No configured harassment or intimidation indicators were detected. This does not prove the interaction is harmless.")

    actions = []
    if score >= 2:
        actions.extend([
            "Avoid escalating the exchange; consider pausing before replying.",
            "Save relevant messages and dates if you may need to report the interaction.",
            "Use the platform's block or report tools if the contact is unwanted or continues.",
        ])
    else:
        actions.append("Consider the surrounding conversation and tone before drawing conclusions.")

    actions.extend([
        "If there is an immediate safety concern, contact a trusted adult or appropriate local emergency support.",
        "Do not share passwords, one-time codes, home addresses, or other sensitive personal information.",
    ])

    return AnalysisResponse(
        module=ModuleName.CYBERSHIELD,
        status="COMPLETED",
        risk_level=risk,
        indicators=indicators,
        explanation=(
            "CyberShield reviewed only the text voluntarily submitted. It identifies wording patterns "
            "that may warrant attention; it cannot determine intent, verify events, or diagnose a relationship."
        ),
        limitations=[
            "This is a rule-based text review, not a determination that a person is abusive or dangerous.",
            "Meaning depends on context, tone, language, culture, and the wider conversation.",
            "No sender identity, account, device, location, or external service was accessed.",
        ],
        recommended_actions=list(dict.fromkeys(actions)),
    )
