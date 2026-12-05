"""EPSS (FIRST): the estimated probability, 0 to 1, that a CVE is exploited within 30 days. The whole daily file is downloaded
(about 3 MB packed, 420 000 CVEs), so the request does not say which vulnerabilities this machine has."""
import gzip
import zlib
from io import BytesIO

NAME = "epss"
URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DOC = "EPSS probability that a vulnerability gets exploited"
MAX_TEXT = 100_000_000                                                  # unpacked; about 12 MB on 2026-12-05


def parse(raw: bytes) -> dict:
    """{CVE id: probability}"""
    try:
        text = gzip.GzipFile(fileobj=BytesIO(raw)).read(MAX_TEXT + 1)
    except (EOFError, zlib.error) as e:
        raise ValueError(f"damaged gzip file: {e}") from e
    if len(text) > MAX_TEXT:
        raise ValueError("unpacks to more than expected")
    lines = [l for l in text.decode().splitlines() if not l.startswith("#")]
    if not lines or not lines[0].startswith("cve,epss"):
        raise ValueError("not an EPSS file: no `cve,epss` header")
    out = {}
    for line in lines[1:]:
        cve, score = line.split(",")[:2]
        out[cve] = float(score)
        if not 0 <= out[cve] <= 1:
            raise ValueError(f"{cve}: {score} is not a probability")
    if not out:
        raise ValueError("an EPSS file without scores")
    return out
