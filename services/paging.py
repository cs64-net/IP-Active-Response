"""Server-side paging, search, sort and filters for list views (Requirements 16.15, 24.2).

A route declares a ``View`` with the SQL expressions it allows, then calls
``parse`` on the request arguments and ``fetch`` on a connection. Only the
expressions of the View go into the SQL text; request values are bound parameters.

An invalid argument raises ``PagingError``, which Flask turns into a 400 JSON
response naming the value.
"""

import json
import re
from typing import NamedTuple

from werkzeug.exceptions import BadRequest
from werkzeug.wrappers import Response

DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 500
_MAX_OFFSET = 2**63 - 1  # largest integer SQLite binds


class View(NamedTuple):
    """What one list view can sort, search and filter on.

    sorts: sort name -> SQL expression.
    default_sort: a sort name, with a leading ``-`` for descending.
    search: SQL expressions that the search text is matched against.
    filters: argument name -> (SQL expression, allowed values or None for any).
    key: unique expression that orders rows with equal sort values, so that
        no row is repeated or lost between pages.
    """

    sorts: dict
    default_sort: str
    search: tuple = ()
    filters: dict = {}
    key: str = "id"


class Request(NamedTuple):
    page: int
    page_size: int
    where: tuple  # conditions, joined with AND
    params: tuple
    order_by: str


class PagingError(BadRequest):
    """A paging argument is invalid."""

    def __init__(self, name, value):
        super().__init__(f"Invalid {name}: {value!r}")

    def get_response(self, environ=None, scope=None):
        body = json.dumps({"success": False, "message": self.description})
        return Response(body, status=400, mimetype="application/json")


def _positive(args, name, default, maximum):
    value = args.get(name)
    if value is None:
        return default
    # The length limit keeps int() away from huge inputs
    if not re.fullmatch(r"[0-9]{1,19}", value) or not 1 <= int(value) <= maximum:
        raise PagingError(name, value)
    return int(value)


def escape_like(text):
    """Make ``%``, ``_`` and ``\\`` literal in a LIKE pattern using ``ESCAPE '\\'``."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def parse(args, view):
    """Read ``page``, ``page_size``, ``search``, ``sort`` and the view's filters.

    ``sort`` is a name from ``view.sorts``, with a leading ``-`` for descending.
    Empty ``search``, ``sort`` and filter values mean none.
    """
    page_size = _positive(args, "page_size", DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE)
    page = _positive(args, "page", 1, _MAX_OFFSET // page_size)

    sort = args.get("sort") or view.default_sort
    name = sort.removeprefix("-")
    if name not in view.sorts:
        raise PagingError("sort", sort)
    direction = "DESC" if sort.startswith("-") else "ASC"
    order_by = f"{view.sorts[name]} {direction}, {view.key} {direction}"

    where, params = [], []
    search = args.get("search")
    if search and view.search:
        pattern = f"%{escape_like(search)}%"
        where.append("(" + " OR ".join(f"{column} LIKE ? ESCAPE '\\'" for column in view.search) + ")")
        params += [pattern] * len(view.search)
    for name, (column, allowed) in view.filters.items():
        value = args.get(name)
        if not value:
            continue
        if allowed is not None and value not in allowed:
            raise PagingError(name, value)
        where.append(f"{column} = ?")
        params.append(value)

    return Request(page, page_size, tuple(where), tuple(params), order_by)


def fetch(conn, request, columns, source, where=(), params=()):
    """Return one page of ``SELECT columns FROM source``.

    ``columns``, ``source`` (tables and joins) and ``where`` are SQL written by
    the caller, never request values. ``params`` belong to ``where``.

    Returns ``{"items", "total", "page", "page_size", "pages"}``.
    """
    conditions = [f"({condition})" for condition in (*where, *request.where)]
    body = f"FROM {source}"
    if conditions:
        body += " WHERE " + " AND ".join(conditions)
    values = (*params, *request.params)
    total = conn.execute(f"SELECT COUNT(*) {body}", values).fetchone()[0]
    rows = conn.execute(
        f"SELECT {columns} {body} ORDER BY {request.order_by} LIMIT ? OFFSET ?",
        (*values, request.page_size, (request.page - 1) * request.page_size),
    ).fetchall()
    return {
        "items": [dict(row) for row in rows],
        "total": total,
        "page": request.page,
        "page_size": request.page_size,
        "pages": max(1, -(-total // request.page_size)),
    }
