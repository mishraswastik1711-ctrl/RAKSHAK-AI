from backend.app.schemas.common import AnalysisResponse, ModuleName


def analyze_identity(content: str) -> AnalysisResponse:
    text = content.lower()
    indicators = []
    score = 0

    patterns = [
        (["pretending to be", "impersonating", "fake account",
          "posing as", "someone created an account in my name"],
         "Possible impersonation or fake-account indicators.", 3),

        (["send me your otp", "share your otp", "verification code",
          "one-time password", "login code"],
         "Request for a sensitive verification code.", 3),

        (["account will be suspended", "account will be blocked",
          "verify your account immediately", "urgent account recovery"],
         "Urgent account-verification or recovery language.", 2),

        (["send your password", "share your password",
          "provide your login details", "enter your credentials"],
         "Request for passwords or login credentials.", 3),

        (["unofficial support", "fake customer care",
          "claiming to be support", "pretending to be bank staff"],
         "Possible misleading support or staff identity claim.", 2),

        (["click this link to recover", "recover your account here",
          "confirm your identity through this link"],
         "Account-recovery link or identity-confirmation request.", 2),
    ]

    for phrases, message, weight in patterns:
        if any(phrase in text for phrase in phrases):
            indicators.append(message)
            score += weight

    if score >= 6:
        risk = "SUSPICIOUS"
        explanation = (
            "Multiple identity or account-security warning signs were detected. "
            "Verify the source through an independently trusted channel."
        )
    elif score >= 2:
        risk = "REVIEW"
        explanation = (
            "Some identity or account-security warning signs were detected. "
            "Review the request before taking action."
        )
    else:
        risk = "LOW_CONCERN"
        explanation = (
            "No configured identity-risk patterns were detected. "
            "This does not establish that the content is genuine or safe."
        )

    if not indicators:
        indicators.append("No configured identity-risk indicators detected.")

    return AnalysisResponse(
        module=ModuleName.IDENTITYSHIELD,
        status="COMPLETED",
        risk_level=risk,
        confidence=None,
        indicators=indicators,
        explanation=explanation,
        limitations=[
            "This is a preliminary rule-based text analysis, not an identity verification.",
            "No accounts, profiles, devices, websites, or external databases were checked.",
            "A risk result is an indicator, not proof of impersonation or fraud.",
            "Do not submit passwords, OTPs, recovery codes, or sensitive identity numbers.",
        ],
        recommended_actions=[
            "Never share passwords, OTPs, or account recovery codes.",
            "Verify unexpected requests using an independently obtained official contact.",
            "Review account login activity and security settings if concerned.",
            "Report suspected impersonation through the platform's official reporting process.",
        ],
    )