"""Manual browser check of the wizard and dashboard tab against a running app.

Run inside the Playwright image with APP=http://host:5000 on a fresh database.
"""
import os
import re

import requests
from playwright.sync_api import expect, sync_playwright

APP = os.environ["APP"]
PASSWORD = "browser-long-password-1"

with sync_playwright() as p:
    page = p.chromium.launch().new_page(viewport={"width": 1400, "height": 900})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("dialog", lambda d: d.accept())

    page.goto(f"{APP}/login")
    page.fill("input[name=username]", "admin")
    page.fill("input[name=password]", "admin")
    page.press("input[name=password]", "Enter")
    page.wait_for_url(re.compile("devices|dashboard"))
    page.evaluate("""pw => fetch('/users/change-password', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({current_password: 'admin', new_password: pw})})""", PASSWORD)
    page.wait_for_timeout(1500)
    page.evaluate("fetch('/welcome-seen', {method: 'POST'})")  # hide the first-login popup
    page.wait_for_timeout(500)
    page.evaluate("""() => fetch('/devices/add-json', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({device_type: 'linux', hostname: '10.255.255.1', username: 'root', password: 'x'})})""")
    page.wait_for_timeout(1500)

    page.goto(f"{APP}/honeypot")
    page.evaluate("localStorage.setItem('honeypot-intro-seen', '1')")
    page.reload()
    page.click("text=Add honeypot")
    page.click("#hpNext")
    expect(page.locator("#hpError")).to_contain_text("name")
    page.fill("#hpName", "browser-pot")
    page.fill("#hpIp", "10.9.0.1")
    page.click("#hpWizard summary")
    page.fill("#hpServer", "10.77.0.5:8000")
    page.screenshot(path="/out/wizard1.png")
    page.click("#hpNext")
    assert page.locator(".hp-svc.on").count() == 0, "nothing selected by default"
    page.click("#hpNext")
    expect(page.locator("#hpError")).to_contain_text("at least one")
    page.click("[data-svc=ssh] span")
    page.screenshot(path="/out/wizard2.png")
    page.click("#hpNext")
    expect(page.locator("#hpCmd")).to_contain_text("--yes --config")
    expect(page.locator("#hpCmd")).to_contain_text("http://10.77.0.5:8000/api/v1/honeypot/offline/config")
    assert "http://10.77.0.5:8000/api/v1/honeypot/alert" in page.locator("#hpConf").text_content()
    config = page.locator("#hpConf").text_content()
    assert '"ssh.enabled"' in config and "ftp" not in config and "http.enabled" not in config, config
    page.screenshot(path="/out/wizard3.png")
    page.click("[data-bs-target='#hpTabCopy']")
    with page.expect_download():
        page.click("#hpSaveConf")
    token = page.locator("#hpToken").text_content()
    page.click("#hpNext")
    expect(page.locator("#hpWaitTitle")).to_contain_text("Waiting")
    page.screenshot(path="/out/wizard4.png")
    headers = {"X-Honeypot-Token": token}
    requests.post(f"{APP}/api/v1/honeypot/alert", json={"logtype": 1001, "src_host": ""}, headers=headers)
    expect(page.locator("#hpWaitTitle")).to_have_text("Connected", timeout=10000)
    requests.post(f"{APP}/api/v1/honeypot/alert", headers=headers, json={
        "logtype": 4002, "src_host": "203.0.113.77", "dst_port": 22,
        "logdata": {"USERNAME": "<img src=x onerror=alert(1)>"}})
    page.click("#hpNext")
    page.wait_for_load_state("load")
    expect(page.locator("table").first).to_contain_text("browser-pot")

    page.goto(f"{APP}/dashboard")
    page.click("[data-bs-target='#tabHoneypot']")
    expect(page.locator("#hpbRows")).to_contain_text("203.0.113.77/32")
    expect(page.locator("#hpbRows")).to_contain_text("browser-pot")
    assert page.locator("#hpbRows img").count() == 0
    page.screenshot(path="/out/dashboard.png", full_page=True)
    page.click("[data-bs-target='#tabAlerts']")
    expect(page.locator("#hpaRows")).to_contain_text("203.0.113.77/32")
    page.click("#hpaRows .alert-row >> nth=0")
    expect(page.locator("#hpaRows .detail-grid >> nth=0")).to_contain_text("Source IP")
    assert page.locator("#hpaRows img").count() == 0
    page.wait_for_timeout(6000)  # the row stays open across a refresh
    expect(page.locator("#hpaRows .detail-grid >> nth=0")).to_contain_text("Source IP")
    page.screenshot(path="/out/alerts.png", full_page=True)
    page.fill("#hpaSearch", "nomatch")
    expect(page.locator("#hpaRows")).to_contain_text("No alerts")
    page.click("[data-bs-target='#tabHoneypot']")
    page.click("[data-unblock]")
    expect(page.locator("#hpbRows")).to_contain_text("No IPs", timeout=10000)
    print("JS errors:", errors)
    print("BROWSER OK" if not errors else "BROWSER FAIL")
