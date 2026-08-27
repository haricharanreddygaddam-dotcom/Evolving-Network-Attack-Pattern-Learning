SQL_KEYWORDS = [
    "union",
    "select",
    "drop",
    "insert",
    "delete",
    "update",
    "or 1=1",
    "--",
    "' or '1'='1"
]


def detect_sql(payload):

    if payload is None:
        return False

    payload = payload.lower()

    for keyword in SQL_KEYWORDS:

        if keyword in payload:
            return True

    return False