"""Read public NVD records for one user-entered product. Keep the model local."""

import gzip
import json
import os
import re
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 100
cache = OrderedDict()
lock = threading.Lock()
next_request = 0.0


class LookupFailure(Exception):
    def __init__(self, message, status=502):
        super().__init__(message)
        self.status = status


def tokens(text):
    return re.findall(r"\d+(?:\.\d+)+|[^\W_]+", text.casefold())


def phrase(needle, haystack):
    return (" " + " ".join(needle) + " ") in (" " + " ".join(haystack) + " ")


def product_names(cve):
    """Use affected products and vulnerable CPEs, excluding environment-only CPEs."""
    for entry in cve.get("affected", []):
        for data in entry.get("affectedData", []):
            name = data.get("product", "")
            vendor = data.get("vendor", "")
            yield name
            yield f"{vendor} {name}"
            for version in data.get("versions", []):
                if version.get("status") == "affected":
                    yield f"{vendor} {name} {version.get('version', '')}"
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            if node.get("negate"):
                continue
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue
                fields = match.get("criteria", "").split(":")
                if len(fields) >= 6:
                    yield fields[4]
                    yield " ".join(fields[3:6])


def severity(cve):
    for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = cve.get("metrics", {}).get(version, [])
        if metrics:
            metric = next((m for m in metrics if m.get("type") == "Primary"), metrics[0])
            data = metric.get("cvssData", {})
            return data.get("baseScore"), data.get("baseSeverity", metric.get("baseSeverity", ""))
    return None, ""


def rank(product, records):
    query = tokens(product)
    hits = {}
    for item in records:
        cve = item["cve"]
        ident = cve["id"]
        if cve.get("vulnStatus") == "Rejected" or not re.fullmatch(r"CVE-\d{4}-\d{4,}", ident):
            continue
        description = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        body = tokens(description)
        names = [tokens(name) for name in product_names(cve) if name]
        exact = any(query == name for name in names)
        affected = exact or any(phrase(query, name) for name in names)
        in_text = phrase(query, body)
        if not (affected or in_text or set(query).issubset(body)):
            continue
        # A version in a different part of the description is weak evidence.
        if not (affected or in_text) and any(q[0].isdigit() for q in query):
            continue
        score, level = severity(cve)
        try:
            published = datetime.fromisoformat(cve["published"].replace("Z", "+00:00"))
        except (KeyError, ValueError, AttributeError):
            continue
        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)
        published = published.astimezone(timezone.utc)
        key = (published, exact, affected, in_text, ident)
        reason = "Affected product" if affected else "Description"
        record = dict(id=ident, description=description, score=score, severity=level,
                      published=published.date().isoformat(), match=reason)
        hits[ident] = (key, record)
    return [r for _, r in sorted(hits.values(), key=lambda x: x[0], reverse=True)]


def fetch(product, exact, start=0, size=PAGE_SIZE):
    global next_request
    key = os.environ.get("NVD_API_KEY", "").strip()
    params = urlencode({"keywordSearch": product, "resultsPerPage": size, "startIndex": start})
    url = ENDPOINT + "?" + params + "&noRejected" + ("&keywordExactMatch" if exact else "")
    headers = {"Accept": "application/json", "Accept-Encoding": "gzip", "User-Agent": "SPACE-TMT/1.0"}
    if key:
        headers["apiKey"] = key
    time.sleep(max(0, next_request - time.monotonic()))
    next_request = time.monotonic() + (0.65 if key else 6.1)
    try:
        with urlopen(Request(url, headers=headers), timeout=40) as response:
            stream = gzip.GzipFile(fileobj=response) if response.headers.get("Content-Encoding") == "gzip" else response
            raw = stream.read(48 * 1024 * 1024 + 1)
            if len(raw) > 48 * 1024 * 1024:
                raise LookupFailure("Too many results. Include a vendor or version.")
            data = json.loads(raw)
            if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
                raise LookupFailure("NVD returned an unexpected response. Try again.")
            return data
    except HTTPError as error:
        if error.code in (403, 429):
            raise LookupFailure("NVD limited or denied this request. Please retry later.", 429) from error
        raise LookupFailure("NVD could not complete this search. Please retry later.") from error
    except (OSError, HTTPException, ValueError, EOFError) as error:
        raise LookupFailure("Cannot reach NVD. Check the connection and retry.") from error


def latest(product):
    # NVD orders records by publication time, oldest first. Get the total
    # before walking back from the newest page, including for common products.
    exact = True
    data = fetch(product, exact)
    if not data["vulnerabilities"] and len(product.split()) > 1:
        exact = False
        data = fetch(product, exact)
    first = data["vulnerabilities"]
    total = data["totalResults"]
    end = total
    matches = {}
    scanned = 0
    while end > len(first):
        start = max(len(first), end - PAGE_SIZE)
        page = fetch(product, exact, start, end - start)
        if page["totalResults"] != total:
            raise LookupFailure("NVD results changed during the search. Please retry.")
        batch = page["vulnerabilities"]
        if len(batch) != end - start:
            raise LookupFailure("NVD returned an incomplete page. Please retry.")
        scanned += len(batch)
        for record in rank(product, batch):
            matches.setdefault(record["id"], record)
        end = start
        if len(matches) >= 20:
            break
    for record in rank(product, first):
        matches.setdefault(record["id"], record)
    return list(matches.values())[:20], scanned + len(first), total


def search(product, count=5):
    if not isinstance(product, str) or len(product) > 160 or not tokens(product):
        raise ValueError("Enter a product name up to 160 characters.")
    if type(count) is not int or not 1 <= count <= 20:
        raise ValueError("Choose between 1 and 20 CVEs.")
    product = " ".join(product.split())
    key = product.casefold()
    if not lock.acquire(timeout=10):
        raise LookupFailure("Another NVD request is running. Please retry shortly.", 503)
    try:
        if key not in cache or time.monotonic() - cache[key][0] >= 900:
            results, scanned, total = latest(product)
            cache[key] = (time.monotonic(), results, scanned, total)
            if len(cache) > 64:
                cache.popitem(last=False)
        _, results, scanned, total = cache[key]
        return {"items": results[:count], "scanned": scanned, "total": total}
    finally:
        lock.release()
