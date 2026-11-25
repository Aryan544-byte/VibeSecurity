from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from api import limiter


def request(plan="free"):
    return SimpleNamespace(state=SimpleNamespace(user_plan=plan), client=SimpleNamespace(host="1.2.3.4"))


def test_buckets_are_counted_separately():
    limiter._request_history.clear()
    for _ in range(10):
        limiter.rate_limit_db(request())
    limiter.rate_limit_scan(request())
    limiter.rate_limit_scan(request())
    with pytest.raises(HTTPException) as err:
        limiter.rate_limit_scan(request())
    assert err.value.status_code == 429
