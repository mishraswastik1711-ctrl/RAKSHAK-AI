import json
import re
from typing import Any

from backend.app.schemas.common import AnalysisResponse, ModuleName


SENSITIVE_PERMISSION_GROUPS = {
    "location": {
        "android.permission.access_fine_location",
        "android.permission.access_coarse_location",
        "location",
        "fine_location",
        "coarse_location",
    },
    "contacts": {
        "android.permission.read_contacts",
        "android.permission.write_contacts",
        "contacts",
        "read_contacts",
        "write_contacts",
    },
    "microphone": {
        "android.permission.record_audio",
        "microphone",
        "record_audio",
    },
    "camera": {
        "android.permission.camera",
        "camera",
    },
    "messages": {
        "android.permission.read_sms",
        "android.permission.send_sms",
        "read_sms",
        "send_sms",
        "sms",
    },
    "call_logs": {
        "android.permission.read_call_log",
        "read_call_log",
        "call_log",
    },
    "files": {
        "android.permission.read_external_storage",
        "android.permission.write_external_storage",
        "read_external_storage",
        "write_external_storage",
        "manage_external_storage",
        "all_files_access",
    },
    "phone": {
        "android.permission.read_phone_state",
        "read_phone_state",
        "phone_state",
    },
}

POLICY_SIGNALS = {
    "data collection": (
        r"\bcollect(?:s|ed|ing)?\b.{0,60}\b(personal|device|usage|location|contact|data)\b",
        "The supplied policy text appears to describe collection of user or device data.",
        1,
    ),
    "third-party sharing": (
        r"\b(share|sell|disclose|transfer)\b.{0,80}\b(third[- ]part(?:y|ies)|partner|advertis(?:er|ing)|vendor)\b",
        "The supplied policy text mentions sharing or transferring information to third parties.",
        2,
    ),
    "retention": (
        r"\b(retain|retention|store|stored|storage)\b",
        "The supplied policy text discusses data storage or retention; check the duration and purpose.",
        1,
    ),
    "deletion rights": (
        r"\b(delete|deletion|erase|remove)\b.{0,80}\b(data|account|personal information)\b",
        "The supplied policy text mentions deletion; verify whether the process and timelines are clear.",
        -1,
    ),
    "security safeguards": (
        r"\b(encrypt|encryption|security safeguards|access control)\b",
        "The supplied policy text mentions a security safeguard. This wording alone does not verify implementation.",
        -1,
    ),
}


def _clean_strings(value: Any, limit: int = 80) -> list[str]:
    if not isinstance(value, list):
        return []
    cleaned = []
    for item in value[:limit]:
        if isinstance(item, str) and item.strip():
            cleaned.append(item.strip()[:200])
    return cleaned


def analyze_app(content: str) -> AnalysisResponse:
    """Assess user-supplied app metadata, permissions, and policy text only."""
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return AnalysisResponse(
            module=ModuleName.APPSHIELD,
            status="COMPLETED",
            risk_level="REVIEW",
            indicators=["AppShield expects structured JSON input; the submitted content was not valid JSON."],
            explanation="No app assessment could be completed because the input was not valid JSON.",
            limitations=["No app store, device, developer, or network lookup was performed."],
            recommended_actions=["Submit a JSON object containing app_name, developer, description, permissions, and privacy_policy."],
        )

    if not isinstance(data, dict):
        data = {}

    app_name = str(data.get("app_name", "")).strip()[:160]
    developer = str(data.get("developer", "")).strip()[:160]
    description = str(data.get("description", "")).strip()[:2000]
    permissions = _clean_strings(data.get("permissions"))
    policy = str(data.get("privacy_policy", "")).strip()[:6000]

    indicators: list[str] = []
    actions: list[str] = []
    score = 0
    normalized_permissions = {re.sub(r"\s+", "_", p.lower()).strip() for p in permissions}
    matched_groups: list[str] = []

    for group, aliases in SENSITIVE_PERMISSION_GROUPS.items():
        if any(p in aliases or any(alias in p for alias in aliases if len(alias) > 5) for p in normalized_permissions):
            matched_groups.append(group)

    if matched_groups:
        indicators.append("Sensitive permission categories supplied: " + ", ".join(sorted(matched_groups)) + ".")
        score += min(len(matched_groups), 5)
        actions.append("Check whether each sensitive permission is essential to the app's main features.")

    if len(matched_groups) >= 3:
        indicators.append("Several sensitive permission categories appear together and deserve closer review.")
        score += 2

    if not permissions:
        indicators.append("No permission list was supplied, so permission-related risk could not be assessed.")
        score += 1

    if not app_name or not developer:
        indicators.append("App name or developer information is missing.")
        score += 1
        actions.append("Verify the app name and developer against the official app-store listing.")

    if description:
        desc_lower = description.lower()
        if any(term in desc_lower for term in ("guaranteed returns", "free money", "disable security", "share your otp")):
            indicators.append("The description contains wording that warrants independent verification.")
            score += 2

    policy_findings = 0
    if policy:
        for label, (pattern, explanation, weight) in POLICY_SIGNALS.items():
            if re.search(pattern, policy, flags=re.IGNORECASE | re.DOTALL):
                indicators.append(f"Privacy-policy review: {explanation}")
                score += weight
                policy_findings += 1
        if policy_findings == 0:
            indicators.append("No configured policy wording signals were detected; this does not establish that the policy is safe.")
    else:
        indicators.append("No privacy-policy text was supplied; policy practices could not be reviewed.")
        score += 1

    score = max(0, score)
    if score >= 6:
        risk = "SUSPICIOUS"
    elif score >= 2:
        risk = "REVIEW"
    else:
        risk = "LOW_CONCERN"

    if not actions:
        actions.append("Review the app's official listing and install it only from a trusted source.")
    actions.extend([
        "Grant permissions only when needed and review them periodically in device settings.",
        "Do not provide passwords, one-time codes, or payment credentials in response to app prompts.",
    ])

    identity = app_name or "The submitted app"
    explanation = (
        f"{identity} was assessed using only the app details, permission names, and privacy-policy text "
        "provided by the user. The result is a preliminary review, not a verdict that the app is malicious or safe."
    )

    return AnalysisResponse(
        module=ModuleName.APPSHIELD,
        status="COMPLETED",
        risk_level=risk,
        indicators=indicators,
        explanation=explanation,
        limitations=[
            "This is a local heuristic assessment, not an AI verdict or a malware scan.",
            "No app installation, device inspection, app-store lookup, developer verification, or network request was performed.",
            "Permission names and privacy-policy wording may be incomplete or inaccurate; risk indicators are not proof of malicious behavior.",
        ],
        recommended_actions=list(dict.fromkeys(actions)),
    )
