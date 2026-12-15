# Dokumentasi Modul Monitoring (Scheduler, Drift, Alert)

| Atribut | Nilai |
|---|---|
| Pemilik | Person E, Sultan (Monitoring System Developer) |
| Acuan | PRD Bagian 9.5 (FR-MON-01..10), 10.11-10.13, 12, 16.4, 17.2 (T-12..T-16) |
| Folder | `monitoring/`, `contracts/` (3 schema), `deployment/cron/`, `tests/` |
| Runtime | Python 3.10+ (VM: Ubuntu 22.04, Python 3.10.12), hanya stdlib; `jsonschema` dan `pytest` untuk test |
| Status | Selesai dan teruji; sudah dipanggil oleh `integration/run_audit.py` (commit `f521404`) dan teruji end-to-end dengan checker asli secara lokal; belum dijalankan di VM |

## 1. Ringkasan

Modul ini menjalankan audit secara berkala, membandingkan hasil audit terbaru dengan audit sebelumnya (configuration drift), membuat dan menutup alert, serta menyimpan riwayat audit. Modul ini **tidak** mengevaluasi rule (tugas checker) dan **tidak** menghitung skor (tugas scoring engine); input utamanya adalah `compliance_results.json` dari checker.

| Requirement | Implementasi |
|---|---|
| FR-MON-01 `install` / `run-once` / `status` | `monitoring/scheduler.py` |
| FR-MON-02 interval hourly/daily | `--interval hourly\|daily` atau env `AUDIT_SCHEDULE` |
| FR-MON-03 cegah overlap | lock non-blocking pada `data/state/pipeline.lock`, run kedua dicatat `skipped_locked` |
| FR-MON-04 riwayat audit | `monitoring/history.py`: `history/audits/<audit_id>.json` + `audit_history.json` (maks 500 / 90 hari) |
| FR-MON-05 drift detector | `monitoring/drift_detector.py` |
| FR-MON-06 `--rebaseline` | `drift_detector.py --rebaseline`, `monitor.py --rebaseline`, `scheduler.py run-once --rebaseline` |
| FR-MON-07 alert + dedupe | `monitoring/alert_system.py` |
| FR-MON-08 recovery | `alert_system.py` (FAIL -> PASS menutup alert, membuat alert `recovery`) |
| FR-MON-09 central logging | `monitoring/common.py:log_event` -> `logs/audit.log` (JSON lines); cron menulis `logs/cron.log` |
| FR-MON-10 uji drift | otomatis dengan fixture (`tests/test_end_to_end.py`); langkah uji di VM ada di Bagian 12 |

## 2. Struktur File

```text
monitoring/
├── __init__.py
├── common.py          # path, waktu UTC, canonical JSON, atomic write, logger JSON lines
├── drift_detector.py  # hasil sebelumnya vs terbaru -> drift_events.json   (CLI)
├── alert_system.py    # hasil + drift -> alert_logs.json                    (CLI)
├── history.py         # salinan audit + index audit_history.json
├── monitor.py         # process_audit(): titik panggil untuk run_audit.py   (CLI)
└── scheduler.py       # install | run-once | status                         (CLI)
contracts/
├── drift_events.schema.json
├── alert_logs.schema.json
└── audit_history.schema.json
deployment/cron/compliance-auditor     # file /etc/cron.d untuk layout /opt/compliance-auditor
tests/
├── fixtures/monitoring/build_fixtures.py    # compliance_results dari policy/test_cases.json
├── fixtures/monitoring/fake_run_audit.py    # pengganti sementara integration/run_audit.py
├── fixtures/monitoring/compliance_results_*.json
└── test_*.py                                # 63 test
```

## 3. Alur dan Integrasi

```text
cron (auditor, tiap jam)
  └─ scheduler.py run-once            ambil lock data/state/pipeline.lock (non-blocking)
       └─ integration/run_audit.py    (orkestrator)  env COMPLIANCE_PIPELINE_LOCK_HELD=1
            ├─ checker   -> latest/compliance_results.json   (Rafi)
            ├─ scoring   -> latest/scoring_results.json      (Izhar)
            ├─ risk      -> latest/risk_priorities.json      (Izhar)
            └─ monitor.process_audit(results, scoring)        (modul ini)
                 ├─ drift_detector  -> servers/<id>/latest/drift_events.json
                 ├─ alert_system    -> alert_logs.json
                 ├─ history         -> servers/<id>/history/audits/<audit_id>.json + audit_history.json
                 ├─ state           -> servers/<id>/state/last_results.json  (hanya jika tanpa ERROR)
                 └─ log             -> logs/audit.log
```

Cara pemanggilan dari `run_audit.py` (satu baris per server):

```python
from monitoring.monitor import process_audit

summary = process_audit(results, scoring=scoring, base_dir=data_dir, rebaseline=args.rebaseline)
# summary: audit_id, server_id, first_run, drift_events, regressions, new_alerts,
#          resolved_alerts, open_alerts, state_updated, webhook_sent
```

Alternatif lewat CLI: `python monitoring/monitor.py --results <file> [--scoring <file>] [--data-dir <dir>] [--rebaseline]` dengan exit code 0 (sukses), 1 (audit berisi ERROR), 2 (input tidak valid).

Sudah diterapkan di `integration/run_audit.py` (commit `f521404`): `run_audit.py` melewati lock jika `COMPLIANCE_PIPELINE_LOCK_HELD=1`, memanggil `process_audit()` dengan dokumen skor yang berisi `audit_id`, dan menyerahkan penulisan `state/` dan `history/` ke modul ini. Setelah itu `run_audit.py` menulis salinan datar format DATA_CONTRACT untuk dashboard; salinan tersebut bukan tanggung jawab modul ini.

## 4. Drift Detection

Input: `state/last_results.json` (audit baik terakhir) dan `compliance_results.json` saat ini. Perbandingan per `rule_id`; nilai `actual` dibandingkan dalam bentuk canonical JSON (key terurut) sehingga perbedaan urutan key tidak dianggap drift.

| `event_type` | Kondisi | `direction` | Alert |
|---|---|---|---|
| `status_changed` | PASS -> FAIL/ERROR | `regression` | `drift_regression` |
| `status_changed` | FAIL/ERROR -> PASS | `improvement` | `recovery` (lewat alert system) |
| `status_changed` | FAIL <-> ERROR | `info` | tidak ada |
| `actual_changed` | status sama, `actual` berbeda | `info` | tidak ada |
| `new_rule` / `removed_rule` | rule muncul/hilang | `info` | `removed_rule` menutup alert rule tersebut |

- Run pertama (state belum ada): `events` kosong, `first_run: true`, `previous_audit_id: null`.
- `baseline_changed: true` jika `baseline_version` berbeda. Event tetap dicatat, tetapi **tidak** ada `drift_regression` (PRD 12.3: tidak ada alert drift massal).
- `--rebaseline`: event kosong, `rebaseline: true`, hasil saat ini dijadikan state baru.
- `server_id` berbeda antara state dan hasil saat ini dianggap error input.

## 5. Alert System

| Pemicu | `type` | `severity` | Siklus hidup |
|---|---|---|---|
| FAIL dan belum ada alert terbuka untuk rule itu | `compliance_failure` | severity rule | `open` |
| PASS -> FAIL/ERROR (dan baseline tidak berubah) | `drift_regression` | severity rule | `open` |
| FAIL berulang | tidak ada alert baru | | alert terbuka: `occurrences + 1`, `last_seen_at` diperbarui |
| FAIL/ERROR -> PASS | `recovery` | `info` | alert terbuka rule itu menjadi `resolved` + `resolved_at`; alert recovery langsung `resolved` |
| Ada rule ERROR | `audit_error` (`rule_id: "ALL"`) | `high` | satu per server; ditutup saat audit berikutnya tanpa ERROR |

- Dedupe per `(server_id, rule_id, type)`.
- `alert_id` = `alt-<UTC compact>-<rule_id|ALL>`, ditambah `-2`, `-3` jika bentrok pada detik yang sama.
- Deskripsi alert berbahasa Indonesia untuk dashboard, contoh: `Configuration drift terdeteksi pada PORT-001 (Open TCP ports match allowlist): status PASS -> FAIL, nilai [22] -> [22, 8080].`
- Retensi: alert yang `last_seen_at` lebih tua dari 90 hari dihapus; jika lebih dari 1.000, alert `open` dipertahankan lebih dulu, sisanya yang terbaru.
- Webhook opsional: set `ALERT_WEBHOOK_URL` (http/https). Alert baru dikirim sebagai `{"alerts": [...]}` dengan `urllib`, timeout 5 detik; kegagalan tidak menggagalkan pipeline. Default nonaktif.

## 6. Riwayat dan State

| File | Isi | Retensi |
|---|---|---|
| `data/servers/<id>/history/audits/<audit_id>.json` | salinan utuh `compliance_results.json` | ikut index |
| `data/audit_history.json` | `runs[]`: `audit_id`, `server_id`, `hostname`, `started_at`, `finished_at`, `result_file` (relatif terhadap `data/`), `summary`, `weighted_score`, `classification`, `new_alerts`, `resolved_alerts` | 500 entri terbaru, 90 hari; file salinan yang terhapus dari index ikut dihapus |
| `data/servers/<id>/state/last_results.json` | audit baik terakhir (acuan drift) | ditimpa tiap audit tanpa ERROR |

- `weighted_score` dan `classification` diambil dari `scoring_results.json` (Izhar) jika `audit_id` cocok; jika belum ada, nilainya `null`. Modul ini tidak menghitung skor sendiri.
- Audit yang berisi ERROR **tidak** menimpa state, agar audit sukses berikutnya dibandingkan dengan audit baik terakhir dan tidak memicu "improvement" palsu.

## 7. Scheduler

| Perintah | Fungsi |
|---|---|
| `scheduler.py install [--interval hourly\|daily] [--dry-run]` | pasang/perbarui jadwal di crontab user yang menjalankan (default: `auditor`), tanpa root; blok ditandai `# BEGIN compliance-auditor` sehingga idempoten dan entri lain tidak tersentuh |
| `sudo scheduler.py install --system [--cron-file PATH]` | tulis `/etc/cron.d/compliance-auditor` (mode 0644, isi sama dengan `deployment/cron/compliance-auditor`) |
| `scheduler.py run-once [--rebaseline] [--pipeline PATH] [--timeout 300]` | ambil lock, jalankan pipeline, teruskan exit code (0/1/2); lock sedang dipegang -> exit 0 + log `skipped_locked`; timeout -> exit 2 + log `pipeline_timeout` |
| `scheduler.py status` | JSON: terpasang atau tidak, mode, interval, baris cron, lock, pipeline ada atau tidak, audit terakhir, jumlah alert terbuka |

Jadwal: `hourly` = `0 * * * *` (default), `daily` = `0 2 * * *` (UTC, zona waktu VM `Etc/UTC`).

Baris cron untuk VM (`deployment/cron/compliance-auditor`):

```cron
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 * * * * auditor /usr/bin/nice -n 10 /usr/bin/timeout 330 /opt/compliance-auditor/venv/bin/python /opt/compliance-auditor/monitoring/scheduler.py run-once >> /opt/compliance-auditor/logs/cron.log 2>&1
```

`run-once` membatasi pipeline 300 detik; `timeout 330` di luar adalah pengaman jika scheduler sendiri macet. Lock memakai `fcntl.flock` pada file yang sama dengan `flock -n` (util-linux), sehingga `flock -n data/state/pipeline.lock ...` manual juga saling mengunci dengan scheduler (diuji di `test_lock_is_compatible_with_flock_command`).

## 8. Logging

`logs/audit.log`, satu objek JSON per baris:

```json
{"ts":"2026-12-15T04:00:00Z","level":"warning","module":"monitoring","audit_id":"20261215T040000Z-vm-kjk-01","server_id":"vm-kjk-01","event":"drift_regression","rule_id":"PORT-001"}
```

| Modul | Event |
|---|---|
| `scheduler` | `run_started`, `run_finished` (exit_code, duration_ms), `skipped_locked`, `pipeline_timeout`, `pipeline_missing`, `schedule_installed` |
| `monitoring` | `drift_regression` (per rule), `state_kept_previous`, `monitoring_finished` (ringkasan) |

Rotasi log mengikuti PRD 12.5 (`/etc/logrotate.d/compliance-auditor`, deployment oleh Viko/Razana).

## 9. Kontrak Output

Schema draf ada di `contracts/` dan dipakai oleh test. Format mengikuti PRD Bagian 10 (keputusan kelompok: PRD menjadi acuan, bukan `DATA_CONTRACT.md`).

| File | Schema | Field tambahan opsional |
|---|---|---|
| `drift_events.json` | `contracts/drift_events.schema.json` | `first_run`, `rebaseline` (boolean) |
| `alert_logs.json` | `contracts/alert_logs.schema.json` | tidak ada |
| `audit_history.json` | `contracts/audit_history.schema.json` | tidak ada |

Sesuai PRD 10.14, penambahan field opsional tetap `schema_version` `1.0`. Folder `contracts/` dimiliki Viko; ketiga schema ini diserahkan sebagai draf dari pemilik data.

## 10. Catatan

1. **Lock dipegang scheduler, bukan `/usr/bin/flock` di baris cron.** PRD 12.1 membungkus `run_audit.py` dengan `flock -n`, sementara PRD 12.2 langkah 1 juga meminta `run_audit.py` mengambil lock yang sama; karena lock `flock` berlaku per open file description, kombinasi itu membuat setiap run melewati dirinya sendiri. Cron memanggil `scheduler.py run-once` (PRD 7.2 langkah 1), scheduler memegang lock, dan `run_audit.py` melewati lock bila `COMPLIANCE_PIPELINE_LOCK_HELD=1`. **Sudah diterapkan** di `integration/run_audit.py` (`f521404`).
2. **Pemicu audit lain sebaiknya lewat scheduler.** Tombol "Run Audit Sync" di dashboard (`POST /api/pipeline/run`, `integration/runner.py`) menjalankan pipeline tanpa lock ini, sehingga bisa berjalan bersamaan dengan audit dari cron. Jika tombol dipertahankan, panggil `scheduler.py run-once`.
3. **Mode install default ke crontab `auditor`.** PRD 16.2 langkah 6 menjalankan `sudo -u auditor scheduler.py install`, tetapi baris cron di PRD 12.1 berformat `/etc/cron.d` yang tidak bisa ditulis `auditor`. Default memakai crontab milik `auditor`; `--system` tersedia untuk `admin` dengan `sudo`.
4. **State hanya diperbarui oleh audit tanpa ERROR.** PRD menyebut "hasil audit sukses terakhir" tanpa definisi; di sini "sukses" berarti tidak ada rule ERROR.
5. **ERROR tanpa regresi** tidak membuat `compliance_failure` per rule; cukup satu `audit_error` per server agar dashboard tidak dibanjiri alert saat SSH/collector gagal.
6. **Python 3.10.** PRD menulis Ubuntu 24.04 / Python 3.12, tetapi VM terverifikasi Ubuntu 22.04 / Python 3.10.12 (2026-12-15). Kode dan test dijalankan di Python 3.10 dan 3.12.
7. **Format output tetap PRD 10.11-10.13.** Dashboard membaca `alert_logs.json` dan `audit_history.json` yang sama lewat alias di `integration/loader.py` (`f521404`); `drift_events.json` tidak dibaca dashboard.

## 11. Pengujian

Menjalankan test (dari root repo):

```bash
python3 -m venv venv && ./venv/bin/pip install -r requirements-dev.txt
./venv/bin/python -m pytest -q tests/
```

| File test | Jumlah | Cakupan |
|---|---|---|
| `test_common.py` | 6 | waktu, canonical JSON, atomic write, logger |
| `test_drift.py` | 15 | T-12, regresi, improvement, actual_changed, urutan key, baseline_changed, rule baru/hilang, rebaseline, schema, CLI |
| `test_alerts.py` | 17 | T-13, T-14, T-15, audit_error, dedupe, id unik, retensi, webhook, schema, CLI |
| `test_history_monitor.py` | 10 | index riwayat, scoring null, upsert, retensi + hapus file, state saat ERROR, rebaseline, log, exit code |
| `test_scheduler.py` | 14 | interval, file cron, install idempoten (crontab palsu), `--system`, run-once, timeout, **T-16**, kompatibilitas `flock(1)`, status |
| `test_end_to_end.py` | 1 | TC-01 -> TC-05 -> TC-05 -> TC-01 -> TC-07 -> TC-01 lewat `scheduler.py run-once` |
| **Total** | **63** | lulus di Python 3.10.22 dan 3.12.3 |

Fixture dibuat dari `policy/test_cases.json` (status diambil dari `expected_status`, bukan dihitung) oleh `tests/fixtures/monitoring/build_fixtures.py`, ditambah `REAL-VM` dari fakta VM asli (2026-12-15, semua PASS). Setelah checker Rafi tersedia, fixture diganti/ditambah dengan output checker asli.

Demo lokal tanpa server:

```bash
mkdir -p /tmp/demo && export COMPLIANCE_DATA_DIR=/tmp/demo/data COMPLIANCE_LOG_DIR=/tmp/demo/logs
echo '["TC-01","TC-05","TC-05","TC-01"]' > /tmp/demo/queue.json
export FAKE_AUDIT_QUEUE=/tmp/demo/queue.json COMPLIANCE_PIPELINE=$PWD/tests/fixtures/monitoring/fake_run_audit.py
for i in 1 2 3 4; do ./venv/bin/python monitoring/scheduler.py run-once; done
./venv/bin/python monitoring/scheduler.py status
jq '.alerts[] | {type, rule_id, status, occurrences}' /tmp/demo/data/alert_logs.json
```

## 12. Langkah Pengujian di VM (FR-MON-10, T-12 s.d. T-16)

Prasyarat: kode repo (termasuk checker dan `integration/run_audit.py`) sudah terpasang di `/opt/compliance-auditor` beserta venv, direktori `data/` dan `logs/` dimiliki `auditor:compliance` mode `2750`. Semua perintah dijalankan sebagai `admin`.

```bash
APP=/opt/compliance-auditor
sched()  { sudo -u auditor "$APP/venv/bin/python" "$APP/monitoring/scheduler.py" "$@"; }
alerts() { sudo jq -c '.alerts[] | {type, rule_id, status, occurrences}' "$APP/data/alert_logs.json"; }
```

| Langkah | Perintah | Hasil yang diharapkan | Test |
|---|---|---|---|
| 1. Kondisi awal compliant | `sudo bash $APP/server_config/apply-compliant.sh` | 4 rule kembali patuh | |
| 2. Audit pertama | `sched run-once` | run pertama, tanpa drift, tanpa alert, `state/last_results.json` terisi | T-12 |
| 3. Terapkan pelanggaran | `sudo bash $APP/server_config/apply-noncompliant.sh --scenario port-001` | listener uji di `0.0.0.0:8080` | |
| 4. Audit kedua | `sched run-once`, lalu `alerts` | alert `drift_regression` PORT-001 terbuka, nilai `[22] -> [22, 8080]` | T-13 |
| 5. Audit ketiga tanpa perubahan | `sched run-once`, lalu `alerts` | tidak ada alert baru, `occurrences` = 2 | T-15 |
| 6. Kembalikan konfigurasi | `sudo bash $APP/server_config/apply-compliant.sh` | port 8080 ditutup | |
| 7. Audit keempat | `sched run-once`, lalu `alerts` | alert PORT-001 `resolved` dan ada alert `recovery` | T-14 |
| 8. Dua run bersamaan | `sched run-once & sched run-once; wait` | salah satu run dicatat `skipped_locked` di `logs/audit.log` | T-16 |
| 9. Cek status | `sched status` | audit terakhir tercatat, `open_alerts` = 0, lock tidak dipegang | |

Bukti yang disimpan: `logs/audit.log`, `data/alert_logs.json`, `data/audit_history.json`, dan tangkapan layar terminal tiap langkah. Untuk skenario demo PRD 17.5, langkah 3 dapat memakai `--scenario demo` (SSH-001 + PORT-001).
