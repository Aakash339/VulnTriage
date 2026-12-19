"""Bounded package-only OSV retrieval for exposure analysis."""

import json

import requests

URL = "https://api.osv.dev/v1/query"
MAX_PAGES = 5
MAX_BYTES = 8 * 1024 * 1024
MAX_ADVISORIES = 2000


def fetch_advisories(name, ecosystem):
    """Return (advisories, complete). Partial pages are never treated as complete."""
    payload = {"package": {"name": name, "ecosystem": ecosystem}}
    records, tokens = [], set()
    for _ in range(MAX_PAGES):
        try:
            with requests.post(URL, json=payload, timeout=(5, 15), stream=True,
                               allow_redirects=False) as response:
                if response.status_code != 200:
                    return records, False
                body = bytearray()
                for chunk in response.iter_content(65536):
                    body.extend(chunk)
                    if len(body) > MAX_BYTES:
                        return records, False
                data = json.loads(body)
            if (not isinstance(data, dict) or "error" in data or "code" in data
                    or (data and not ({"vulns", "next_page_token"} & data.keys()))
                    or not isinstance(data.get("vulns", []), list)):
                return records, False
            page = data.get("vulns", [])
            if len(records) + len(page) > MAX_ADVISORIES or any(not isinstance(v, dict) for v in page):
                return records, False
            records.extend(page)
            token = data.get("next_page_token")
            if token is None or token == "":
                return records, True
            if not isinstance(token, str) or len(token) > 4096 or token in tokens:
                return records, False
            tokens.add(token)
            payload = {"package": {"name": name, "ecosystem": ecosystem}, "page_token": token}
        except (requests.RequestException, ValueError, UnicodeError, RecursionError):
            return records, False
    return records, False
