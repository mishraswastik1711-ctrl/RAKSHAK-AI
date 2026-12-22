
import json
import re
from typing import Any

from backend.app.schemas.common import AnalysisResponse, ModuleName


SENSITIVE_PERMISSION_GROUPS = {
    "location": {
        "access_fine_location", "access_coarse_location",
        "access_background_location", "location",
        "fine_location", "coarse_location", "background_location",
    },
    "contacts": {
        "read_contacts", "write_contacts", "get_accounts", "contacts",
    },
    "microphone": {"record_audio", "microphone"},
    "camera": {"camera"},
    "messages": {
        "read_sms", "send_sms", "receive_sms",
        "receive_mms", "receive_wap_push", "sms",
    },
    "call_logs": {
        "read_call_log", "write_call_log",
        "process_outgoing_calls", "call_log",
    },
    "files": {
        "read_external_storage", "write_external_storage",
        "manage_external_storage", "all_files_access",
        "access_media_location",
    },
    "phone": {
        "read_phone_state", "read_phone_numbers",
        "call_phone", "answer_phone_calls", "phone_state",
    },
    "accessibility": {
        "bind_accessibility_service", "accessibility_service",
    },
    "screen_overlay": {
        "system_alert_window", "draw_over_other_apps", "overlay",
    },
    "app_installation": {
        "request_install_packages", "install_packages",
    },
    "usage_monitoring": {
        "package_usage_stats", "get_usage_stats",
    },
    "notifications": {
        "bind_notification_listener_service",
        "notification_listener", "notification_access",
    },
    "package_visibility": {"query_all_packages"},
    "device_administration": {"bind_device_admin", "device_admin"},
    "battery_management": {
        "request_ignore_battery_optimizations",
        "ignore_battery_optimizations",
    },
}


POLICY_SIGNALS = {
    "data collection": (
        r"\bcollect(?:s|ed|ing)?\b.{0,60}\b"
        r"(?:personal|device|usage|location|contact|financial)?\s*data\b",
        "The supplied policy text describes collection of user or device data.",
        1,
    ),
    "third-party sharing": (
        r"\b(?:share|sell|disclose|transfer)\b.{0,80}\b"
        r"(?:third[- ]part(?:y|ies)|partners?|advertisers?|vendors?)\b",
        "The supplied policy text mentions sharing or transferring information to third parties.",
        2,
    ),
    "retention": (
        r"\b(?:retain|retention|store|stored|storage)\b",
        "The supplied policy text discusses data storage or retention; check the duration and purpose.",
        1,
    ),
    "deletion rights": (
        r"\b(?:delete|deletion|erase|remove)\b.{0,80}\b"
        r"(?:data|account|personal information)\b",
        "The supplied policy text mentions deletion; verify whether the process and timelines are clear.",
        -1,
    ),
    "security safeguards": (
        r"\b(?:encrypt|encryption|security safeguards|access control)\b",
        "The supplied policy text mentions a security safeguard. This wording alone does not verify implementation.",
        -1,
    ),
}


NEGATION_PATTERN = re.compile(
    r"\b(?:do\s+not|does\s+not|did\s+not|"
    r"don't|doesn't|didn't|never|not|no)\s*$",
    re.IGNORECASE,
)


def _as_text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit]


def _clean_strings(value: Any, limit: int = 80) -> list[str]:
    if not isinstance(value, list):
        return []

    return [
        item.strip()[:200]
        for item in value[:limit]
        if isinstance(item, str) and item.strip()
    ]


def _normalize_permission(permission: str) -> str:
    value = permission.strip().lower()
    value = re.sub(r"\s+", "_", value)
    return value.replace("-", "_")


def _permission_matches(permission: str, aliases: set[str]) -> bool:
    normalized = _normalize_permission(permission)

    return any(
        normalized == alias or normalized.endswith("." + alias)
        for alias in aliases
    )


def _has_unnegated_match(text: str, pattern: str) -> bool:
    """
    Detect a policy signal while ignoring straightforward negations
    immediately preceding its action verb.
    """
    for match in re.finditer(
        pattern,
        text,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        prefix = text[max(0, match.start() - 50):match.start()]

        if NEGATION_PATTERN.search(prefix):
            continue

        return True

    return False


def _invalid_response(message: str) -> AnalysisResponse:
    return AnalysisResponse(
        module=ModuleName.APPSHIELD,
        status="COMPLETED",
        risk_level="REVIEW",
        indicators=[message],
        explanation=(
            "No reliable app assessment could be completed from the submitted input."
        ),
        limitations=[
            "No app store, device, developer, or network lookup was performed."
        ],
        recommended_actions=[
            "Submit a JSON object containing app_name, developer, "
            "description, permissions, and privacy_policy."
        ],
    )


def analyze_app(content: str) -> AnalysisResponse:
    """Assess voluntarily supplied app metadata and policy text."""

    try:
        data = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return _invalid_response(
            "AppShield expects structured JSON input; the submitted content was not valid JSON."
        )

    if not isinstance(data, dict):
        return _invalid_response(
            "The submitted JSON must be an object containing app metadata."
        )

    app_name = _as_text(data.get("app_name"), 160)
    developer = _as_text(data.get("developer"), 160)
    description = _as_text(data.get("description"), 2000)
    permissions = _clean_strings(data.get("permissions"))
    policy = _as_text(data.get("privacy_policy"), 6000)

    indicators: list[str] = []
    actions: list[str] = []
    score = 0

    matched_groups = []

    for group, aliases in SENSITIVE_PERMISSION_GROUPS.items():
        if any(
            _permission_matches(permission, aliases)
            for permission in permissions
        ):
            matched_groups.append(group)

    if matched_groups:
        indicators.append(
            "Sensitive permission categories supplied: "
            + ", ".join(sorted(matched_groups))
            + "."
        )
        score += 2
        actions.append(
            "Check whether each sensitive permission is essential "
            "to the app's advertised features."
        )

    if len(matched_groups) >= 3:
        indicators.append(
            "Several sensitive permission categories appear together "
            "and deserve closer review."
        )
        score += min(len(matched_groups) - 2, 3)

    if not permissions:
        indicators.append(
            "No permission list was supplied, so permission-related "
            "risk could not be assessed."
        )
        score += 1

    if not app_name or not developer:
        indicators.append("App name or developer information is missing.")
        score += 1
        actions.append(
            "Verify the app name and developer against the official app-store listing."
        )

    if description:
        description_signals = [
            (
                r"\bguaranteed\s+(?:returns|profits|income)\b",
                "The description makes a guaranteed financial outcome claim.",
            ),
            (
                r"\bshare\s+(?:your\s+)?otp\b",
                "The description appears to encourage sharing a one-time code.",
            ),
            (
                r"\bdisable\s+(?:your\s+)?security\b",
                "The description appears to encourage disabling security protections.",
            ),
            (
                r"\bfree\s+money\b",
                "The description uses a financial incentive claim that deserves verification.",
            ),
        ]

        for pattern, finding in description_signals:
            if re.search(pattern, description, re.IGNORECASE):
                indicators.append(finding)
                score += 2

    policy_findings = 0

    if policy:
        for label, (pattern, explanation, weight) in POLICY_SIGNALS.items():
            if _has_unnegated_match(policy, pattern):
                indicators.append(
                    f"Privacy-policy review ({label}): {explanation}"
                )
                score += weight
                policy_findings += 1

        if policy_findings == 0:
            indicators.append(
                "No configured policy wording signals were detected. "
                "This does not establish that the policy or app is safe."
            )
    else:
        indicators.append(
            "No privacy-policy text was supplied; policy practices could not be reviewed."
        )
        score += 1

    score = max(0, score)

    if score >= 6:
        risk = "SUSPICIOUS"
    elif score >= 2:
        risk = "REVIEW"
    else:
        risk = "LOW_CONCERN"

    if not actions:
        actions.append(
            "Review the app's official listing and install it only from a trusted source."
        )

    actions.extend([
        "Grant permissions only when needed and review them periodically in device settings.",
        "Do not provide passwords, one-time codes, or payment credentials in response to app prompts.",
    ])

    identity = app_name or "The submitted app"

    explanation = (
        f"{identity} was assessed using only the app details, permission names, "
        "and privacy-policy text provided by the user. The result is a preliminary "
        "heuristic review, not a verdict that the app is malicious or safe."
    )

    return AnalysisResponse(
        module=ModuleName.APPSHIELD,
        status="COMPLETED",
        risk_level=risk,
        indicators=indicators,
        explanation=explanation,
        limitations=[
            "This is a local rule-based heuristic assessment, not a malware scan or validated AI verdict.",
            "No app installation, device inspection, app-store lookup, developer verification, or network request was performed.",
            "Permission names and privacy-policy wording may be incomplete or inaccurate; risk indicators are not proof of malicious behaviour.",
            "Some sensitive permissions are legitimate when required by an app's core features.",
        ],
        recommended_actions=list(dict.fromkeys(actions)),
    )
