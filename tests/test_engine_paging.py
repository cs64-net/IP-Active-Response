"""Tests for services/paging.py and the list indexes (Requirements 16.15, 24.2)."""

import sqlite3

import pytest
from flask import Flask, request

from database import init_db
from services import paging

VIEW = paging.View(
    sorts={"name": "name", "kind": "kind"},
    default_sort="name",
    search=("name", "note"),
    filters={"kind": ("kind", ("a", "b")), "note": ("note", None)},
)


@pytest.fixture
def conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, kind TEXT, note TEXT)")
    conn.executemany(
        "INSERT INTO t (name, kind, note) VALUES (?, ?, ?)",
        [("alpha", "a", "50% done"), ("beta", "b", "500 done"), ("a_c", "a", None),
         ("abc", "b", None), ("back\\slash", "a", None)],
    )
    yield conn
    conn.close()


def names(conn, **args):
    result = paging.fetch(conn, paging.parse(args, VIEW), "name", "t")
    return [item["name"] for item in result["items"]]


def test_defaults(conn):
    result = paging.fetch(conn, paging.parse({}, VIEW), "name", "t")
    assert (result["page"], result["page_size"], result["pages"], result["total"]) == (1, 50, 1, 5)


def test_pages_with_equal_sort_values_make_up_the_whole(conn):
    seen = []
    for page in ("1", "2", "3"):
        seen += names(conn, sort="-kind", page=page, page_size="2")
    assert seen == ["abc", "beta", "back\\slash", "a_c", "alpha"]
    assert names(conn, page="4", page_size="2") == []


@pytest.mark.parametrize("search, expected", [
    ("50%", ["alpha"]), ("a_c", ["a_c"]), ("\\", ["back\\slash"]), ("BET", ["beta"]),
])
def test_search_is_literal(conn, search, expected):
    assert names(conn, search=search) == expected


def test_filters_combine_with_search_and_caller_conditions(conn):
    req = paging.parse({"kind": "a", "search": "a", "sort": "-name"}, VIEW)
    result = paging.fetch(conn, req, "name", "t", where=("name != ? OR 0",), params=("a_c",))
    assert [item["name"] for item in result["items"]] == ["back\\slash", "alpha"]
    assert result["total"] == 2
    assert names(conn, note="x' OR 1=1 --") == []


def test_largest_page_size_is_accepted():
    assert paging.parse({"page_size": "500"}, VIEW).page_size == 500


@pytest.mark.parametrize("name, value", [
    ("page", "0"), ("page", "-1"), ("page", "1.5"), ("page", ""), ("page", "9" * 19),
    ("page_size", "0"), ("page_size", "501"), ("page_size", "ten"),
    ("sort", "id; DROP TABLE t"), ("kind", "c"),
])
def test_invalid_value_is_a_400_naming_it(name, value):
    app = Flask(__name__)
    app.add_url_rule("/list", view_func=lambda: str(paging.parse(request.args, VIEW)))
    response = app.test_client().get("/list", query_string={name: value})
    assert response.status_code == 400
    assert response.get_json() == {"success": False, "message": f"Invalid {name}: {value!r}"}


def test_list_indexes_exist(tmp_path):
    path = str(tmp_path / "t.db")
    init_db(path)
    db = sqlite3.connect(path)
    for index, columns in (("idx_audit_user", ["user"]), ("idx_opq_created", ["created_at", "id"])):
        assert [row[2] for row in db.execute(f"PRAGMA index_info({index})")] == columns
    db.close()
