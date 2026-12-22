
import os

from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address


def rate_limit_key(request: Request) -> str:
    remote_address = get_remote_address(request)

    # Isolate rate-limit buckets between pytest test cases.
    test_id = os.getenv("PYTEST_CURRENT_TEST")

    if test_id:
        return f"test:{test_id}:{remote_address}"

    return remote_address


limiter = Limiter(
    key_func=rate_limit_key,
    default_limits=[],
    storage_uri=os.getenv(
        "RATE_LIMIT_STORAGE_URI",
        "memory://",
    ),
    headers_enabled=False,
)
