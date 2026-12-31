# Engine Review

## Test baseline

Recorded before any application code change.

| Item | Value |
|---|---|
| Commit | `a5c30ed2504fb553c2d924372f64bd40e29faa80` (branch `security-review-update`, clean working tree) |
| Command | `.venv\Scripts\python -m pytest tests` (run with `-rfEsxX` added to list failures and skips) |
| Python | 3.15.2 on Windows (the `Dockerfile` uses 3.12) |
| Collected | 70 |
| Passed | 70 |
| Failed | 0 |
| Skipped | 0 |
| Warnings | 4 (`datetime.utcnow()` deprecation in `services/push_orchestrator.py`) |

Failing tests: none.

### Environment limitation

`.venv\Scripts\python -m pip install -r requirements-dev.txt` exits with code 1 on this machine. `crc32c` and `python-pkcs11`, both dependencies of `oci`, fail to build because Microsoft C++ Build Tools are not installed.

The pinned packages were already present in `.venv`, but `pip check` reports these problems for `oci` 2.195.1:

- Not installed: `aiohttp`, `circuitbreaker`, `crc32c`, `pyopenssl`, `python-pkcs11`, `pytz`.
- Out of its allowed range: `cryptography` 51.0.1 (needs below 51.0.0) and `python-dateutil` 4.0.0 (needs below 3.0.0).

As a result, `import oci` and `clients.oci_nsg_client` fail with `ModuleNotFoundError: No module named 'pytz'`. The 70 passing tests do not exercise the OCI client.

## Summary

The review changed the block, unblock and cleanup engine on branch `security-review-update`. Every finding E-01 to E-62 was confirmed; none was disproven. TLS, SSH, authentication, Docker, credential storage and dependency versions were outside the scope of this work.

Read [Limits of verification](#limits-of-verification) before relying on any device type other than Linux and pfSense, and [Operator notes](#operator-notes) before upgrading.

## Findings

"Confirmed" says how: *reproduced* (a script or failing test showed it), *live* (seen on the running deployment) or *read* (from the code). Test files are in `tests/`. `test_eNN_*` means every test with that prefix in the named file.

### Engine

| ID | File and function | Description | Confirmed | Status | Test or benchmark |
|---|---|---|---|---|---|
| E-01 | `push_orchestrator.handle_failure` | Terminal auth/config failures were re-dispatched on every poll. | reproduced | fixed | `test_engine_dispatch.py::test_e01_*`, `test_engine_retry.py::test_e01_*` |
| E-02 | `push_orchestrator` decommission deletion | A device was deleted after a partial cleanup failure. | reproduced | fixed | `test_engine_decommission.py::test_e02_*` |
| E-03 | `rules_engine.process_unblock` | A queued or retrying `add` could run after the unblock. | reproduced | fixed | `test_engine_checkpoint.py::test_e03_*`, `test_engine_rules.py::test_e03_*` |
| E-04 | `push_orchestrator.dispatch_batch` | Three status updates per IP, with no index by device. | read | fixed | `test_engine_checkpoint.py::test_e04_*` |
| E-05 | `queue_processor`, `process_pending_operations` | One slow device delayed all others. | read | fixed | `test_engine_dispatch.py::test_e05_*` |
| E-06 | `blocklist_service.add_ips_bulk`, `rules_engine.process_block` | Per-IP queries and per-pair inserts. | read | fixed | `test_engine_bulk.py::test_e06_*`, `test_engine_rules.py::test_e06_*`, benchmark `block` |
| E-07 | `onboard_device`, `decommission_device`, `get_operation_status` | Unbounded IP lists; `too many SQL variables` at 40,000 IPs. | reproduced | fixed | `test_engine_checkpoint.py::test_e07_*`, `test_engine_op_queue.py::test_e07_*`, benchmark `block` |
| E-08 | `diff_sync_engine.apply_diff` | Failed chunks were recorded as applied or dropped; the feed was rewritten on every refresh. | read | fixed | `test_engine_feed.py`, `test_prop_10_feed.py`, benchmark `feed_sync` |
| E-09 | `dns_block_manager.refresh_entry` | One operation per stale IP; bare and `/32` forms never matched, so shared IPs looked exclusive. | reproduced | fixed | `test_engine_dns.py`, `test_prop_12_dns_release.py` |
| E-10 | `diff_sync_engine._is_ip_exclusive_to_feed` | DNS and honeypot references were ignored when a feed dropped an IP. | read | fixed | `test_engine_ownership.py`, `test_prop_11_ownership.py` |
| E-11 | `reconciliation_engine.compute_drift` | `1.2.3.4` and `/32` differed, so each cycle unblocked listed IPs; IPv6 routes were never read. | reproduced, live | fixed | `test_engine_reconcile_urgent.py::test_e11_*`, `test_engine_reconcile_routes.py` |
| E-12 | `rules_engine.compute_device_operations`, reconciliation | Nothing re-converged a push whose attempts ran out. | read | fixed (gap); dead method not required: it has no callers, so it changes no behaviour | `test_engine_sweep.py::test_e12_*`, `test_prop_20_convergence.py` |
| E-13 | `op_queue.enqueue` | `max_retry_attempts` was never read. | read | fixed | `test_engine_op_queue.py::test_e13_*`, `test_engine_rules.py::test_e07_e13_*` |
| E-14 | `rules_engine.cleanup_audit_log` | Finished queue rows were never purged; audit purge was one unbounded delete. | read | fixed | `test_engine_cleanup.py::test_e14_*`, benchmark `cleanup` |
| E-15 | `pfsense_client.remove_null_routes_bulk` | The routes page was fetched again for every IP. POSTs stay per IP because pfSense has no bulk route form. | read | fixed | `test_client_pfsense_routes.py::test_e15_*` |
| E-16 | `status_monitor.check_device` | Sequential checks; Juniper and Check Point always `offline`. | read | fixed | `test_engine_status.py::test_e16_*` |
| E-17 | `push_orchestrator` device lock | Check-then-set race. | read | fixed (race); `ConnectionPool`, `services/push_engine.py` and `_compute_lock` not required: unused code that changes no behaviour | `test_engine_dispatch.py::test_e17_*` |
| E-18 | `blocklist_service.get_blocklist`, dashboard routes | About 100,000 queries per poll at 50,000 IPs. | read | fixed | `test_engine_queries.py`, benchmark `view_blocklist` |
| E-19 | `push_orchestrator.handle_failure` | Keyword match read "401 IPs failed" as an auth error; per-IP errors were discarded. | reproduced | fixed | `test_engine_retry.py::test_e19_*`, `test_client_errors_http.py::test_e19_*` |
| E-20 | `dispatch_batch` | A retry re-sent every IP. | read | fixed | `test_engine_checkpoint.py::test_e20_*` |
| E-21 | `dispatch_batch` | Cancelling a running operation was undone. | reproduced | fixed | `test_engine_dispatch.py::test_e21_*` |
| E-22 | `dispatch_batch` | A retrying `remove` could delete a re-blocked IP. | read | fixed | `test_engine_checkpoint.py::test_e22_*` |
| E-23 | `decommission_device`, `process_block` | Retrying adds and new blocks still targeted a device being removed. | read | fixed | `test_engine_rules.py::test_e23_*`, `test_engine_decommission_offline.py::test_e23_*` |
| E-24 | source exclusivity checks, honeypot removal | IPs shared between sources were released too early or never. | reproduced | fixed | `test_engine_honeypot.py`, `test_engine_ownership.py`, `test_prop_11_ownership.py` |

### Device clients

| ID | File and function | Description | Confirmed | Status | Test |
|---|---|---|---|---|---|
| E-25 | `pfsense_client` alias, `fortinet_client` HTTPS | A failed read was written back as an empty list, wiping the group. | read | fixed | `test_client_pfsense.py::test_e25_*`, `test_client_fortinet.py::test_e25_*` |
| E-26 | `oci_nsg_client` | The added NSG rules allow the address instead of blocking it. OCI adds now fail; removal still works. | read | fixed | `test_client_oci.py::test_e26_*` |
| E-27 | `pfsense_client` null routes | Substring matching (`1.1.1.1` matched `11.1.1.1`); failed apply reported success. | read | fixed | `test_client_pfsense_routes.py::test_e27_*` |
| E-28 | `pfsense_client` alias | `/24` and `/32` of one address collided. | read | fixed | `test_client_pfsense.py::test_e28_*` |
| E-29 | `azure_nsg_client`, `gcp_firewall_client` rule names | Same collision in rule names. | read | fixed | `test_client_cloud.py::test_e29_*` |
| E-30 | `aws_waf_client` | Stale `LockToken` on retry; `list_ip_sets` not paginated. | read | fixed | `test_client_aws.py::test_e30_*` |
| E-31 | `palo_alto_client`, Juniper clients | Failed or timed-out commits counted as success. | read | fixed | `test_client_palo_alto.py`, `test_client_juniper.py` |
| E-32 | `cisco_ios_client`, `cisco_asa_client` | Most error replies counted as success. | read | fixed | `test_client_cisco.py::test_e32_*` |
| E-33 | `checkpoint_client` | Group results ignored; failed deletes counted as success. | read | fixed | `test_client_checkpoint.py::test_e33_*` |
| E-34 | `palo_alto_client` HTTPS delete | Any HTTP 200 counted as success. | read | fixed | `test_client_palo_alto.py::test_https_delete_status_is_parsed` |
| E-35 | `fortinet_client` HTTPS | Removing the last member sent a member named `none`. | read | fixed | `test_client_fortinet.py::test_e35_*` |
| E-36 | `palo_alto_client` HTTPS commit | An accepted commit job counted as applied. It was first rated "not required"; the client now waits for the job result (Requirement 7.8). | read | fixed | `test_client_confirmation.py::test_palo_alto_https_commit_waits_for_the_job` |

### Offline handling, settings and web interface

| ID | File and function | Description | Confirmed | Status | Test or benchmark |
|---|---|---|---|---|---|
| E-37 | all clients, `handle_failure` | An unreachable device used up the retry budget and the work was lost. | reproduced | fixed | `test_engine_offline.py::test_e37_*`, `test_client_errors_*.py::test_e37_*` |
| E-38 | operation selection | Offline devices were contacted and queued for. | reproduced | fixed | `test_engine_offline.py::test_e38_*`, benchmark `fleet` |
| E-39 | `status_monitor` | Returning online triggered no synchronization. | reproduced | fixed | `test_engine_recovery.py::test_e39_*`, `test_engine_status_routes.py::test_e39_*` |
| E-40 | `onboard_device` | A new unreachable device lost its initial sync. | reproduced | fixed | `test_engine_offline.py::test_e40_*`, `test_engine_pending_work.py::test_e40_*` |
| E-41 | `onboard_device` | Retrying adds were queued twice. | reproduced | fixed | `test_engine_rules.py::test_e41_*`, `test_engine_pending_work.py::test_e41_*` |
| E-42 | `app.create_app` | Intervals applied only after a restart. | reproduced | fixed | `test_engine_schedule.py::test_e42_*` |
| E-43 | `status_monitor` | Fixed check interval; any non-200 counted as offline. | reproduced | fixed | `test_engine_status.py::test_e43_*`, `test_engine_schedule.py` |
| E-44 | `settings_routes`, `handle_failure` | Missing inputs and bounds; uncapped retry delay. | read | fixed | `test_engine_settings.py`, `test_engine_settings_routes.py`, `test_prop_30_settings.py` |
| E-45 | `/api/dashboard` | Every entry and badge returned on every poll. | read | fixed | `test_engine_api_dashboard.py`, `test_engine_ui_layouts.py`, benchmark `view_blocklist`, `fleet` |
| E-46 | `/api/operations` | Every queue row with its IP list, unpaged. | read | fixed | `test_engine_api_operations.py`, benchmark `view_operations` |
| E-47 | `get_blocked_summary` | Several queries per blocked IP on each poll. | read | fixed | `test_engine_api_honeypot.py::test_e47_*`, benchmark `view_honeypot_blocks` |
| E-48 | operation routes | No manual retry; a waiting retry could not be cancelled. | read | fixed | `test_engine_manual_retry.py::test_e48_*`, `test_engine_cancel.py` |
| E-49 | `dashboard_routes.clear_stats` | Deleted statuses of work still queued. | read | fixed | `test_engine_cancel.py`, `test_prop_29_clear_stats.py` |
| E-50 | device edit | New address or credentials did not re-send failed work. | read | fixed | `test_engine_manual_retry.py::test_e50_*` |
| E-51 | `settings_routes` block method switch | Failed steps were reported as success and the method saved. | read | fixed | `test_engine_method_switch.py` |
| E-52 | `linux_client`, `pfsense_client`, reconciliation | Manual routes could be deleted or overwritten. | read, then reproduced | fixed | `test_client_linux_routes.py`, `test_client_pfsense_routes.py`, `test_engine_reconcile_routes.py`, `test_engine_route_tagging.py` (`test_e52_*`) |
| E-53 | `push_orchestrator`, reconciliation, `pfsense_client` | pfSense ignored the device's `group_name`. | read | fixed | `test_engine_object_name_use.py`, `test_prop_38_stored_name.py` |
| E-54 | `security.NAME_RE` | One name rule for every vendor. | read | fixed | `test_engine_object_names.py`, `test_prop_37_names.py` |
| E-55 | `update_device` | A rename left the old object and its rules. | read | fixed | `test_engine_object_rename.py`, `test_prop_39_rename.py` |
| E-56 | failure messages | Stale "N IPs failed" entries with no reason. | live | fixed | `test_engine_failed_items.py`, `test_engine_resolve.py`, `test_engine_dismiss.py`, `test_prop_40_reasons.py`, `test_prop_41_active.py` |
| E-57 | `process_block` | A block could cover the app's or device's own addresses. | live | fixed | `test_engine_lockout.py`, `test_prop_42_lockout.py` |
| E-58 | audit writes after device deletion | The foreign key rejected the audit entries. | reproduced | fixed | `test_engine_decommission.py::test_e58_*` |
| E-59 | reconciliation, recovery | About 9,900 removals queued for IPs already absent. | live | fixed | `test_engine_seed_cleanup.py::test_e59_*`, `test_engine_settle.py::test_e59_*` |
| E-60 | `status_monitor` | Fixed 10 s timeout; one failed check cancelled queued work. | reproduced | fixed | `test_engine_check_threshold.py::test_e60_*`, `test_prop_48_threshold.py` |
| E-61 | `add_feed` | The size warning came after the feed was created. | read | fixed | `test_engine_preview.py`, `test_prop_43_preview.py`, `test_prop_44_warnings.py` |
| E-62 | templates | Native popups, CDN assets, no reduced motion, one badge per device. | read | fixed | `test_engine_ui_dialogs.py`, `test_engine_ui_assets.py`, `test_engine_ui_animation.py`, `test_engine_ui_layouts.py` |

## Device client review

State after the changes. All call-level failures now raise a typed `DeviceError`.

| Client | Device calls | Session reuse | Timeouts | Rate limits |
|---|---|---|---|---|
| Linux | Batched shell commands | SSH per operation step | Connect and 60 s exec | n/a |
| pfSense alias | Whole alias per call | One HTTP session | 30 s | None |
| pfSense null route | One POST per route (no bulk form) | One HTTP session | 30 s | None |
| Cisco IOS, ASA | Block send, replies checked per line | One SSH shell | 10 s plus 0.2 s per line | n/a |
| Fortinet SSH | Block send | One SSH shell | 10 s plus per line | n/a |
| Fortinet HTTPS | One request per address plus group writes | `requests.Session` | 30 s | None |
| Palo Alto SSH | Block send, explicit commit result | One SSH shell | 10 s, commit 60 s | n/a |
| Palo Alto HTTPS | One to two requests per IP | `requests.Session` | 30 s, commit job 120 s | None |
| Juniper SRX, MX | Block send, explicit commit result | One SSH shell | 10 s, commit 60 s | n/a |
| Check Point | One request per IP, batched publish | `requests.Session` | 30 s, publish 120 s | None |
| UniFi | Whole list per call | One HTTP session | 30 s | None |
| AWS WAF | One update per IP set | SDK client | SDK default | Backoff on throttling and lock conflicts |
| Azure NSG | One per rule | SDK client | Poller 300 s | Backoff on 429 |
| GCP Firewall | One per rule | SDK client | Operation wait 300 s | Backoff |
| OCI NSG | One per rule (removal only) | SDK client | SDK default | Backoff on 429 |

Per-IP calls in Azure, GCP and Check Point are **not required** to change: grouping addresses into shared rules would change how rules are laid out on existing deployments.

## Apply, removal and cleanup paths

Every path except the two marked writes ends in `op_queue.enqueue`, the only queue inserter. The device worker writes a Device_Record before each call and checkpoints after each chunk.

| Source | Apply | Removal | Cleanup |
|---|---|---|---|
| Manual and API | `RulesEngine.process_block` | `RulesEngine.process_unblock` | Failed work stays in `failed_items`; the sweep retries removals |
| Feeds, geo blocks | `DiffSyncEngine.apply_diff` to `process_block`; only applied chunks are recorded | `DiffSyncEngine.release`, only for IPs no other source holds | Deleting a feed releases its IPs |
| DNS blocking | `DNSBlockManager.refresh_entry` | `_release_ips`, chunked, ownership checked | Stale cleanup and entry deletion |
| Honeypot | `HoneypotManager.process_alert` | `unblock_ip`, `run_expiry_check`, ownership checked | `cleanup_old_alerts` |
| Onboarding and Sync | `pending_work.queue_pending` | n/a | Offline devices get their work on Recovery |
| Decommission | n/a | `queue_pending` removes every recorded IP | Device deleted only when no record and no running row remain |
| Recovery, sweep, re-push | `queue_pending` | `queue_pending`, after a state read on Linux and pfSense | Seeded removals of absent IPs are settled without a call |
| Block method switch, floating rule setup (writes) | `settings_routes` writes the alias directly and records it | `settings_routes` removes the old method's entries | A failed step keeps both methods |

## Limits of verification

- **Real hardware:** one Linux device and two pfSense devices. The deployment has them as Linux null route and pfSense floating rule. The pfSense null route path is not evidenced by that deployment.
- **Every other vendor** (Cisco IOS and ASA, Fortinet, Palo Alto, Juniper SRX and MX, Check Point, UniFi, AWS WAF, Azure NSG, GCP Firewall, OCI) is **unit-tested only**, against fake shells and stubbed HTTP or SDK replies. No command syntax or API reply was checked on a real device.
- **D2:** routes are removed only if they carry the ownership tag. Another program's blackhole routes under protocol 201 cannot be detected without an `rt_protos` entry.
- **D3:** on device types whose state cannot be read, a failed removal keeps its Device_Record and is retried by the sweep. The app cannot confirm what such a device holds beyond its replies.
- **D4:** the manual hardware check of CLI block sending has **not** been done. It remains required before relying on Cisco, Fortinet, Palo Alto or Juniper.
- Benchmarks use fake clients, so they measure database and engine work, not device or network time.

## Operator notes

- **OCI:** existing OCI NSG rules created by earlier versions **allow** the listed addresses. Earlier OCI `success` statuses are wrong. Remove those rules; new OCI adds fail by design.
- **Upgrading** seeds Device_Records from history, so the sweep and Recovery act on existing failed work. Review unfinished and failed `add` and `remove` rows in a copy of the database first.
- **Route tagging:** Linux routes with no `success` record and no outstanding removal stay untagged, are treated as manual, and must be removed by hand.
- **Protocol 201:** another program's blackhole routes under protocol 201 cannot be detected if it has no `rt_protos` entry.
- **Rollback:** an older image leaves `proto 201` routes in place and still lists and removes them.
- **Logs:** `soc_ip_blocker.log` next to the database rotates at 5 MB with five backups. `apscheduler` and `paramiko` log warnings and errors only. The audit log in the database is unchanged.

## Benchmark

`python scripts/benchmark_engine.py` on Windows, Python 3.15, fake clients, temporary databases. Before values are from `scripts/benchmark_baseline.json` (commit `a5c30ed`), after values from `scripts/benchmark_after.json`. Seconds depend on the machine.

### Reference_Scale (50,000 IPs, 20 mixed devices, one worker)

| Workload phase | SQL statements before / after | DB connections before / after | Device calls before / after | Seconds before / after |
|---|---|---|---|---|
| block request | 1,351,639 / 7,053 | 50,005 / 2 | 0 / 0 | 85.8 / 6.1 |
| block dispatch | 2,034,230 / 99,703 | 6,527 / 80 | 1,616 / 3,200 | 42.6 / 36.5 |
| operation status | failed (too many SQL variables) / 3,205 | 1 / 1 | 0 / 0 | n/a / 2.9 |
| unblock request | 151,636 / 53,852 | 4 / 2 | 0 / 0 | 2.1 / 4.2 |
| unblock dispatch | 2,034,230 / 100,303 | 6,527 / 80 | 1,616 / 3,200 | 27.9 / 34.6 |
| onboarding request | 50,015 / 216 | 2 / 2 | 0 / 0 | 0.6 / 0.5 |
| onboarding dispatch | 100,049 / 3,128 | 10 / 4 | 1 / 100 | 1.0 / 2.5 |
| feed initial refresh | 1,403,564 / 59,654 | 50,253 / 101 | 0 / 0 | 86.4 / 6.6 |
| feed initial dispatch | 2,050,694 / 99,703 | 9,663 / 80 | 2,400 / 3,200 | 56.2 / 34.7 |
| feed unchanged refresh | 50,014 / 4 | 3 / 1 | 0 / 0 | 0.5 / 0.1 |
| feed changed refresh | 225,709 / 16,717 | 10,048 / 27 | 0 / 0 | 16.6 / 1.5 |
| feed changed dispatch | 410,374 / 20,403 | 1,983 / 80 | 480 / 640 | 9.7 / 6.6 |
| reconciliation run | 83 / 2,397 | 15 / 71 | 6 / 5 | 0.3 / 20.4 |
| reconciliation dispatch | 600,287 / 448 | 57 / 20 | 9 / 10 | 5.3 / 0.4 |
| audit and queue cleanup | 10 / 262 | 2 / 44 | 0 / 0 | 0.4 / 0.7 |

- Device calls rose because large operations are now split at 500 IPs.
- **Unblock dispatch is still slower than the baseline** (34.6 s against 27.9 s). Each 500 IP chunk commits records before the call and a checkpoint after it, and both commits are synced to disk. Real device calls were not measured.
- **The reconciliation run takes 20 s** against 0.3 s before. It now keeps Device_Records and queues work for drift. It runs in the background and was not changed by the speed work below.
- Block growth check: 106,756 statements and 3,200 device calls for 3,200 chunks, within 60 statements per chunk plus 500. The count includes the connection pragmas, which connection reuse removed, so it was 183,973 before.

### Fleet_Scale (200 devices, 10,000 IPs, 50 unreachable)

| Phase | SQL statements | Device calls | Seconds |
|---|---|---|---|
| block request | 13,333 | 0 | 19.1 |
| dispatch during outage | 126,260 | 3,650 | 62.0 |
| block 500 more while offline | 8,924 | 190 | 10.7 |
| idle queue poll | 35 | 0 | 0.3 |
| 200 device checks | 2,512 | 0 | 2.1 |
| sweep | 6,206 | 40 | 29.9 |
| forced attempts | 2,965 | 50 | 3.5 |

The 50 unreachable devices had no queued rows, no workers and no calls, except one forced attempt each.

| Periodic poll | SQL statements | Response bytes | Seconds |
|---|---|---|---|
| `/api/operations?page=1` | 16 | 24,955 | 1.05 |
| `/api/dashboard` | 26 | 61,939 | 0.75 |
| `/api/devices/status` | 55 | 10,547 | 0.69 |
| `/api/operations/summary` | 8 | 75 | 0.14 |
| audit, honeypot polls | 9 to 16 | under 17,000 | under 0.01 |

Every poll finishes within the 5 s poll interval. No requirement sets a time limit for these polls at Fleet_Scale.

### List_Views (first page, middle page, empty search, each sort; 5 runs)

| View | Slowest median at 10,000 rows / 100,000 rows (s) |
|---|---|
| audit | 0.011 / 0.092 |
| operations | 0.079 / 0.864 |
| honeypot alerts (cap 10,000) | 0.009 / n/a |
| honeypot blocks | 0.065 / 0.438 |
| blocklist (20 devices) | 0.076 / 0.722 |
| feeds | 0.021 / 0.174 |
| DNS entries | 0.016 / 0.161 |
| devices | 0.018 / 0.185 |
| drill-down | 0.017 / 0.157 |

Response sizes did not grow with the row count in any view, and every view meets the 1 s limit of Requirement 24.4. The blocklist view is closest to it after the operations list.

### Speed work

Each cause below was found by profiling. API shapes are unchanged.

| Path | Before | After | Cause | Change |
|---|---|---|---|---|
| blocklist view, 100,000 entries, 20 devices | 2.6 s | 0.72 s | The pending counts looked up 2,000,000 Device_Records in the blocklist one at a time | `pending_work.device_counts` merges the two indexes with `EXCEPT` |
| operations page, Fleet_Scale | 18.9 s | 1.05 s | One Python object per IP per device, 2,000,000 in total | Devices with no failed item, note or skip are counted as sets |
| dashboard and devices polls, Fleet_Scale | 2.0 s | 0.75 s, 0.69 s | The same pending counts | As for the blocklist view |
| operation status, 50,000 IPs | 43 s | 2.9 s | SQLite scanned all of a device's push statuses for every 500 IPs | The query starts from `block_entries`, so it uses the `(block_entry_id, device_id)` key |
| block dispatch | 177.5 s | 36.5 s | A new connection per transaction, about 8 per chunk, each closing checkpointed the WAL; the same index choice; re-parsing stored IPs | A device worker reuses its connections (`database.reuse_connections`); `+status` in one query; `canonical_ip` returns a canonical IPv4 host unchanged |

An index on `push_statuses(device_id)` for rows with a note (`idx_push_statuses_noted`) was added. It is created on upgrade and changes no data.

**Durability is unchanged.** No PRAGMA was changed: the database stays in WAL mode with `synchronous=FULL`, so the records of a chunk are committed and synced before the device is called. Each `get_db` block still commits or rolls back on exit. `tests/test_engine_performance.py` checks this, and that the faster paths give the same results as the plain ones.

## Final test results

`.venv\Scripts\python.exe -m pytest tests -q -n auto`, run after all changes.

| Item | Baseline (`a5c30ed`) | Final |
|---|---|---|
| Collected | 70 | 1,607 |
| Passed | 70 | 1,607 in one parallel run (10 min 25 s) |
| Failed | 0 | 0 |
| Skipped | 0 | 0 |
