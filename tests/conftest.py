import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.ratelimit import RateLimit


@pytest.fixture(autouse=True)
def reset_rate_limits():
    RateLimit.reset_all()
    yield
    RateLimit.reset_all()


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client