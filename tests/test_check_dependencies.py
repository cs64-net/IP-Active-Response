"""The release check fails on a finding or when OSV cannot answer (Requirements 13.1, 13.3).

OSV is replaced by a fake response; no test uses the network.
"""
import io
import json
import urllib.error

import pytest

from scripts import check_dependencies as check


def fake_osv(monkeypatch, vulnerable=(), queries=None):
    """Answer like OSV's querybatch, reporting the named packages."""
    def urlopen(request, timeout):
        sent = json.loads(request.data)["queries"]
        if queries is not None:
            queries.extend(sent)
        results = [{"vulns": [{"id": "GHSA-test"}]}
                   if q["package"]["name"] in vulnerable else {} for q in sent]
        return io.BytesIO(json.dumps({"results": results}).encode())
    monkeypatch.setattr(check.urllib.request, "urlopen", urlopen)


def test_queries_every_shipped_component(monkeypatch, capsys):
    queries = []
    fake_osv(monkeypatch, queries=queries)

    assert check.main() == 0

    sent = {(q["package"]["ecosystem"], q["package"]["name"]) for q in queries}
    assert {("PyPI", "flask"), ("PyPI", "yarl"), ("PyPI", "pip"),
            ("npm", "bootstrap"), ("npm", "bootstrap-icons")} <= sent
    assert "0 with known vulnerabilities" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["flask", "pip", "bootstrap"])
def test_finding_fails_and_names_the_component(monkeypatch, capsys, name):
    fake_osv(monkeypatch, vulnerable={name})

    assert check.main() == 1
    assert f"VULNERABLE: {name} " in capsys.readouterr().out


@pytest.mark.parametrize("answer", [
    urllib.error.URLError("no route"),
    TimeoutError("timed out"),
    b"<html>proxy error</html>",
    b'{"results": []}',
    b"{}",
])
def test_unreachable_or_unusable_osv_fails_closed(monkeypatch, capsys, answer):
    def urlopen(request, timeout):
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(answer)
    monkeypatch.setattr(check.urllib.request, "urlopen", urlopen)

    assert check.main() == 2
    assert "could not be checked" in capsys.readouterr().err


def test_follows_result_pages(monkeypatch):
    pages = [{"results": [{"next_page_token": "more"}]},
             {"results": [{"vulns": [{"id": "GHSA-late"}]}]}]
    monkeypatch.setattr(check, "_post", lambda body: pages.pop(0))
    component = check.Component("PyPI", "flask", "3.1.3")

    assert check.find_vulnerabilities([component]) == {component: ["GHSA-late"]}


@pytest.mark.parametrize("line", ["flask>=3.0", "git+https://example.com/x.git", ""])
def test_rejects_a_lock_it_cannot_read_completely(tmp_path, line):
    lock = tmp_path / "requirements.txt"
    lock.write_text(line)

    with pytest.raises(ValueError):
        check.python_components(str(lock))


def test_rejects_an_unversioned_vendored_asset(tmp_path):
    (tmp_path / "jquery").mkdir()

    with pytest.raises(ValueError, match="jquery"):
        check.vendored_components(str(tmp_path))
