# ============================================================
# SQL INJECTION DETECTOR
# Conservative payload-aware detection
# ============================================================

import re


# Strong SQL injection indicators.
#
# IMPORTANT:
# Do not treat generic comment characters such as "--",
# "/*", or "*/" as SQL injection by themselves. They can
# occur naturally inside binary/encrypted network payloads.
SQL_PATTERNS = (
    "union select",
    "union+select",
    "select * from",
    "select%20",
    "drop table",
    "drop+table",
    "insert into",
    "insert+into",
    "delete from",
    "delete+from",
    "update ",
    "update+",
    "or 1=1",
    "or+1=1",
    "' or '1'='1",
    "' or 1=1",
    '" or 1=1',
)


# Additional structured SQL expressions.
SQL_REGEX_PATTERNS = (
    r"\bunion\s+(?:all\s+)?select\b",
    r"\bselect\s+.+\s+from\b",
    r"\bdrop\s+(?:table|database)\b",
    r"\binsert\s+into\b",
    r"\bdelete\s+from\b",
    r"\bupdate\s+\w+\s+set\b",

    # Common authentication-bypass forms.
    r"(?:'|%27)\s*(?:or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+",
    r"\bor\s+1\s*=\s*1\b",
    r"\band\s+1\s*=\s*1\b",
)


def _extract_payload(payload):
    """Extract the actual payload from a packet/info dictionary."""

    if not isinstance(payload, dict):
        return payload

    candidates = (
        payload.get("payload"),
        payload.get("raw_payload"),
        payload.get("packet_payload"),
        payload.get("data"),
        payload.get("http_payload"),
        payload.get("payload_preview"),
    )

    for value in candidates:
        if value is not None:
            return value

    return ""


def _decode_payload(payload):
    """Return (text, binary_like)."""

    if payload is None:
        return "", False

    if isinstance(payload, bytes):

        if not payload:
            return "", False

        # Decode while retaining enough information to determine
        # whether the payload is actually textual.
        text = payload.decode(
            "utf-8",
            errors="ignore"
        )

        if not text.strip():
            return "", True

        printable = sum(
            1
            for char in text
            if char.isprintable() or char in "\r\n\t"
        )

        ratio = printable / max(len(text), 1)

        # Network encryption/compression/random binary data tends
        # to have a low printable ratio.
        if ratio < 0.70:
            return "", True

        return text, False

    if isinstance(payload, str):

        text = payload.strip()

        if not text:
            return "", False

        # Strings containing a large amount of control data should
        # also be treated as binary-like.
        printable = sum(
            1
            for char in text
            if char.isprintable() or char in "\r\n\t"
        )

        ratio = printable / max(len(text), 1)

        if ratio < 0.70:
            return "", True

        return text, False

    try:
        text = str(payload).strip()
        return text, False
    except Exception:
        return "", False


def detect_sql(payload):

    payload = _extract_payload(payload)

    text, binary_like = _decode_payload(payload)

    # Never classify binary/encrypted-looking traffic as SQL.
    if binary_like:
        return False

    if not text:
        return False

    normalized = text.lower()

    # --------------------------------------------------------
    # Direct strong SQL signatures
    # --------------------------------------------------------

    for pattern in SQL_PATTERNS:

        if pattern in normalized:

            return True

    # --------------------------------------------------------
    # Structured SQL expressions
    # --------------------------------------------------------

    for pattern in SQL_REGEX_PATTERNS:

        try:
            if re.search(
                pattern,
                normalized,
                flags=re.IGNORECASE
            ):
                return True

        except re.error:
            continue

    # --------------------------------------------------------
    # SQL comment syntax is NOT sufficient on its own.
    #
    # "--", "/*", and "*/" are deliberately ignored here.
    # --------------------------------------------------------

    return False
