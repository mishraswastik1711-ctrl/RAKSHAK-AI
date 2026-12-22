
import json

from backend.app.modules.appshield.engine import analyze_app


def make_app(**overrides):
    data = {
        "app_name": "Example App",
        "developer": "Example Developer",
        "description": "A productivity application.",
        "permissions": [],
        "privacy_policy": (
            "We retain limited information and use encryption "
            "to protect stored data."
        ),
    }
    data.update(overrides)
    return json.dumps(data)


def test_invalid_json_returns_review():
    result = analyze_app("{invalid json")

    assert result.status == "COMPLETED"
    assert result.risk_level == "REVIEW"
    assert any("valid JSON" in item for item in result.indicators)


def test_non_object_json_returns_review():
    result = analyze_app(json.dumps(["not", "an", "object"]))

    assert result.risk_level == "REVIEW"
    assert any("must be an object" in item for item in result.indicators)


def test_detects_sensitive_android_permissions():
    result = analyze_app(
        make_app(
            permissions=[
                "android.permission.READ_SMS",
                "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION",
            ]
        )
    )

    assert result.risk_level == "REVIEW"
    combined = " ".join(result.indicators).lower()

    assert "messages" in combined
    assert "microphone" in combined
    assert "location" in combined


def test_detects_accessibility_and_overlay_permissions():
    result = analyze_app(
        make_app(
            permissions=[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ]
        )
    )

    combined = " ".join(result.indicators).lower()

    assert "accessibility" in combined
    assert "screen_overlay" in combined
    assert result.risk_level in {"REVIEW", "SUSPICIOUS"}


def test_detects_background_location_permission():
    result = analyze_app(
        make_app(
            permissions=[
                "android.permission.ACCESS_BACKGROUND_LOCATION"
            ]
        )
    )

    assert any(
        "location" in item.lower()
        for item in result.indicators
    )


def test_negated_third_party_sharing_is_not_flagged():
    result = analyze_app(
        make_app(
            privacy_policy=(
                "We do not share personal information "
                "with third parties."
            )
        )
    )

    assert not any(
        "third-party sharing" in item.lower()
        for item in result.indicators
    )


def test_positive_third_party_sharing_is_flagged():
    result = analyze_app(
        make_app(
            privacy_policy=(
                "We share personal information with third-party partners."
            )
        )
    )

    assert any(
        "third-party sharing" in item.lower()
        for item in result.indicators
    )


def test_detects_guaranteed_financial_claim():
    result = analyze_app(
        make_app(
            description="Earn guaranteed returns with this application."
        )
    )

    assert any(
        "guaranteed financial outcome" in item.lower()
        for item in result.indicators
    )


def test_missing_metadata_is_reported():
    result = analyze_app(
        make_app(app_name="", developer="")
    )

    assert any(
        "missing" in item.lower()
        for item in result.indicators
    )


def test_missing_permissions_and_policy_are_reported():
    result = analyze_app(
        make_app(permissions=[], privacy_policy="")
    )

    combined = " ".join(result.indicators).lower()

    assert "no permission list" in combined
    assert "no privacy-policy text" in combined


def test_non_string_metadata_does_not_crash():
    result = analyze_app(
        json.dumps({
            "app_name": None,
            "developer": 123,
            "description": [],
            "permissions": ["android.permission.CAMERA", None, 123],
            "privacy_policy": None,
        })
    )

    assert result.status == "COMPLETED"
    assert result.risk_level in {
        "LOW_CONCERN",
        "REVIEW",
        "SUSPICIOUS",
    }


def test_low_concern_is_not_claimed_as_safe():
    result = analyze_app(
        make_app()
    )

    assert result.risk_level == "LOW_CONCERN"
    assert any(
        "does not establish" in item.lower()
        or "not proof" in item.lower()
        for item in result.limitations + result.indicators
    )

