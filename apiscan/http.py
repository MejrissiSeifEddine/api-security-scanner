"""Thin wrapper around requests: base URL, pacing, timeout, request counter."""
import time

import requests

USER_AGENT = "apiscan/0.1 (authorized security testing)"


class Client:
    def __init__(self, base_url: str, delay: float = 0.1, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.delay = delay
        self.timeout = timeout
        self.requests_sent = 0
        self._session = requests.Session()
        self._session.headers["User-Agent"] = USER_AGENT

    def request(self, method, path, token=None, headers=None, json=None, data=None):
        """Send one request. Returns the Response, or None on a network error."""
        hdrs = dict(headers or {})
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if self.delay:
            time.sleep(self.delay)
        self.requests_sent += 1
        try:
            return self._session.request(
                method,
                self.base_url + path,
                headers=hdrs,
                json=json,
                data=data,
                timeout=self.timeout,
                allow_redirects=False,
            )
        except requests.RequestException:
            return None


def ok(response) -> bool:
    """True for a 2xx answer."""
    return response is not None and 200 <= response.status_code < 300


def json_or_none(response):
    if response is None:
        return None
    try:
        return response.json()
    except ValueError:
        return None
