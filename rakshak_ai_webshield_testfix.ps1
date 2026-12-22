$ErrorActionPreference = "Stop"
$root = Get-Location

if (-not (Test-Path (Join-Path $root "backend\app\modules\webshield\engine.py"))) {
    throw "Run this script from the RAKSHAK-AI project root."
}

$enginePath = Join-Path $root "backend\app\modules\webshield\engine.py"
$engine = Get-Content $enginePath -Raw

$old = @'
        if scheme not in {"http", "https"} or not hostname:
            raise ValueError("Unsupported or missing URL host.")

        # Accessing .port can raise ValueError for malformed port values.
        _ = parsed.port
'@

$new = @'
        if scheme not in {"http", "https"} or not hostname:
            raise ValueError("Unsupported or missing URL host.")

        # Reject whitespace and common malformed hostname characters.
        if any(char.isspace() for char in hostname):
            raise ValueError("Whitespace is not valid in a hostname.")
        if any(char in hostname for char in '<>"{}|^`'):
            raise ValueError("Invalid character in hostname.")

        # Accessing .port can raise ValueError for malformed port values.
        _ = parsed.port
'@

if (-not $engine.Contains($old)) {
    throw "Could not find the expected URL-validation section. No changes made."
}
$engine = $engine.Replace($old, $new)
Set-Content -Path $enginePath -Value $engine -Encoding utf8

$testPath = Join-Path $root "tests\test_scamshield.py"
$testText = Get-Content $testPath -Raw
$testText = $testText.Replace(
    '"/api/v1/webshield/analyze"',
    '"/api/v1/appshield/analyze"'
)
$testText = $testText.Replace(
    '"https://example.com"',
    '"Example app requests access to contacts."'
)
$testText = $testText.Replace(
    'assert response.json()["module"] == "webshield"',
    'assert response.json()["module"] == "appshield"'
)
Set-Content -Path $testPath -Value $testText -Encoding utf8

Write-Host "Updated URL validation and corrected the outdated module test." -ForegroundColor Green
