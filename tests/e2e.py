"""End-to-end check run manually against live containers (not collected by pytest).

Env: APP=http://host:5000, SSH_HOST=<linux target with root/testpass>
Usage: python tests/e2e.py setup   -> register honeypot, write config and bundle to /out
       python tests/e2e.py verify  -> check the alert arrived and was pushed over SSH
"""
import json
import os
import re
import sys
import time

import requests

APP = os.environ["APP"]
PASSWORD = "e2e-long-password-1"
s = requests.Session()


def csrf():
    return re.search(r'name="csrf-token" content="([^"]+)"', s.get(f"{APP}/devices").text).group(1)


def login(password):
    page = s.get(f"{APP}/login").text
    token = re.search(r'name="csrf-token" content="([^"]+)"', page).group(1)
    return s.post(f"{APP}/login", data={"username": "admin", "password": password, "csrf_token": token},
                  headers={"X-Requested-With": "XMLHttpRequest"}).status_code


def setup():
    print("login default:", login("admin"))
    r = s.post(f"{APP}/users/change-password", headers={"X-CSRF-Token": csrf()},
               json={"current_password": "admin", "new_password": PASSWORD})
    print("change password:", r.status_code, r.json()["success"])
    r = s.post(f"{APP}/devices/add-json", headers={"X-CSRF-Token": csrf()},
               json={"device_type": "linux", "hostname": os.environ["SSH_HOST"], "port": 22,
                     "username": "root", "password": "testpass"})
    print("add linux device:", r.status_code, r.json().get("message"))
    services = {"ssh": 22, "http": 80, "https": 443, "ftp": 21, "telnet": 23, "rdp": 3389, "vnc": 5900,
                "mysql": 3306, "mssql": 1433, "redis": 6379, "httpproxy": 8080, "git": 9418,
                "snmp": 161, "tftp": 69, "sip": 5060}
    r = s.post(f"{APP}/honeypot/instances/add", headers={"X-CSRF-Token": csrf()},
               json={"name": "e2e", "ip_address": "10.50.0.5", "services": services})
    token = r.json()["token"]
    json.dump(r.json()["id"], open("/out/e2e.id", "w"))
    headers = {"X-Honeypot-Token": token}
    r = s.post(f"{APP}/api/v1/honeypot/offline/build", headers={"X-CSRF-Token": csrf()}, timeout=900)
    print("build bundle from UI:", r.status_code, r.json().get("message"))
    bundle = requests.get(f"{APP}/api/v1/honeypot/offline/bundle", headers=headers, timeout=120)
    print("download bundle:", bundle.status_code, len(bundle.content))
    open("/out/e2e-bundle.tar.gz", "wb").write(bundle.content)
    config = requests.get(f"{APP}/api/v1/honeypot/offline/config", headers=headers).json()
    json.dump(config, open("/out/e2e.conf", "w"))


def verify():
    login(PASSWORD)
    time.sleep(15)
    instance = json.load(open("/out/e2e.id"))
    print("connected:", s.get(f"{APP}/honeypot/instances/{instance}/status").json()["connected"])
    for item in s.get(f"{APP}/api/dashboard/honeypot").json()["items"]:
        print("honeypot tab:", item["ip_address"], item["honeypots"], item["services"], item["detail"])
    data = s.get(f"{APP}/api/dashboard").json()
    for entry in data["items"]:
        print("blocked:", entry["ip_address"], entry["added_by"],
              [p["status"] + " " + (p["error_message"] or "") for p in entry["push_status"].get("badges", [])])
    print("total blocked:", data["total_blocked"])


{"setup": setup, "verify": verify}[sys.argv[1]]()
