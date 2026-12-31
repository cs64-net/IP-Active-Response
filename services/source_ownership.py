"""Which IPs stay blocked when a source drops them.

A feed, DNS entry or honeypot holds an IP through its reference rows. A
``block_entries`` row holds it by itself only when a person or an API key added
it, or blocked it again later (``manual_hold``): the ``added_by`` of an
automatic source says who added the IP first, not who still needs it.
"""
from services.ip_validation import ip_variants
from services.op_queue import chunked

# Reference tables: kind -> (table, column naming the owning source)
REFERENCES = {
    "feed": ("feed_entries", "feed_id"),
    "dns": ("dns_resolved_ips", "dns_block_entry_id"),
    "honeypot": ("honeypot_block_entries", "instance_id"),
}
AUTOMATIC_PREFIXES = tuple(f"{kind}:" for kind in REFERENCES)


def held_elsewhere(conn, ips, excluding=None):
    """Return the members of *ips* that something other than *excluding* holds.

    *excluding* names the source that is dropping the IPs, as ``(kind, id)``
    with kind ``feed``, ``dns`` or ``honeypot``. An id of ``None`` excludes
    every source of that kind, and ``excluding=None`` excludes nothing. Manual
    and API entries always count.

    IPs match across spellings and are returned as they were passed in. Runs
    four queries per 500 IPs through *conn*.
    """
    kind, source_id = excluding or (None, None)
    if kind is not None and kind not in REFERENCES:
        raise ValueError(f"Unknown source kind: {kind}")

    held = set()
    for chunk in chunked(list(ips)):
        spellings = {}
        for ip in chunk:
            for variant in ip_variants(ip):
                spellings.setdefault(variant, set()).add(ip)
        values = list(spellings)
        where = f"ip_address IN ({','.join('?' * len(values))})"

        queries = [(
            f"SELECT ip_address FROM block_entries WHERE {where} AND (manual_hold = 1 OR ("
            + " AND ".join("added_by NOT LIKE ?" for _ in AUTOMATIC_PREFIXES) + "))",
            values + [f"{prefix}%" for prefix in AUTOMATIC_PREFIXES],
        )]
        for name, (table, column) in REFERENCES.items():
            sql, params = f"SELECT ip_address FROM {table} WHERE {where}", values
            if name == kind:
                if source_id is None:
                    continue
                sql, params = f"{sql} AND {column} != ?", values + [source_id]
            queries.append((sql, params))

        for sql, params in queries:
            for row in conn.execute(sql, params):
                held.update(spellings[row[0]])
    return held
