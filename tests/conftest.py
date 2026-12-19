"""Block live exposure HTTP while retaining the real analysis path in tests."""
from unittest.mock import Mock, patch

import pytest
import requests


@pytest.fixture(autouse=True)
def offline_exposure_queries():
    client = Mock()
    client.RequestException = requests.RequestException
    client.post.side_effect = requests.ConnectionError("Network disabled in tests")
    with patch("services.osv_exposure.requests", client):
        yield
