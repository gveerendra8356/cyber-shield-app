# CyberShield project status

## Folder recovery — 23 October 2026

The folder contained the original prototype rather than the previously implemented version. Its Git history did not contain the newer implementation. The earlier source edits were recovered from the saved development-session history and reapplied. The cause of the missing files was not established.

Existing Google credentials, the original database, and the original model were preserved. The new application uses a separate database by default. Generated artifacts are now excluded from Git; previously committed copies still exist in Git history.

The missing local environment was recreated as `.venv`. A new private `.env` was generated because none existed. Use its `CYBERSHIELD_API_KEY` for owner sign-in; any key from the earlier installation will not work with this new configuration.

## Implemented scope

| Area | Current implementation |
| --- | --- |
| Configuration | Environment-based URLs, paths, retention, model and scanner settings; startup validation |
| Access | Owner sign-in, separate agent ingestion key, session sign-out, protected API routes |
| Email inspection | Explainable text/URL indicators; optional locally trained text model |
| Exported emails | MIME parsing, HTML links, From/Reply-To comparison, risky attachment filename checks for `.eml` uploads |
| Gmail | Read-only OAuth with state/browser binding and PKCE, explicit connection status, deduplication and bounded polling |
| Desktop agent | Creation/move/risky modification events, persistent retry queue, duplicate prevention and heartbeat |
| Logs | Filtering, pagination, reviews, false-positive notes, CSV export, deletion and retention |
| Awareness | Validated risk assessment, recommendations, quiz feedback and progress history |
| Model training | Operator-provided email dataset, deduplication, held-out split, precision/recall report and confusion matrix |
| Docker | API and dashboard services, health checks, non-root containers, persistent backend volume and optional credentials mount |
| Verification | API, OAuth, storage, model, dashboard and real desktop-agent regression tests; CI configuration |

## How it works

1. The browser opens the Streamlit dashboard. The owner enters the private access key; the dashboard calls the FastAPI backend with that key.
2. Pasted text or uploaded `.eml` content is inspected locally. Results contain specific reasons, extracted links and severity. The backend stores the scan result; email bodies are omitted by default.
3. When explicitly connected, Gmail polling reads recent inbox messages and records results without marking messages read or changing the mailbox.
4. The separate desktop process watches configured folders. It queues filename-based activity indicators locally and sends them to the API using its restricted agent key.
5. SQLite stores scan/activity logs, reviews and awareness history. The dashboard queries this data and lets the owner review or export it.
6. Docker runs the API and dashboard. The desktop watcher remains on Windows, where the monitored folders are located.

## Deployment and usage

Follow [DOCKER.md](DOCKER.md) for Docker startup, Gmail configuration, host-agent connection and stop/restart commands. Follow [README.md](README.md) for local Python startup, configuration, training and database migration.

Docker dashboard: <http://127.0.0.1:8502>. Docker backend health: <http://127.0.0.1:8080/health>.

## Remaining external work and limits

- Gmail requires the operator's Google Cloud setup, matching redirect URI and interactive account consent. Mocked tests do not establish that a real account is connected.
  The existing downloaded Web client configuration does not list `http://127.0.0.1:8080/callback`; verify or add this URI in Google Cloud before using Docker Gmail integration. The local file is only a snapshot of the provider configuration.
- Real-world model accuracy requires a suitable licensed/consented email dataset and independent evaluation. The included model-training tests use synthetic data.
- This is a single-owner installation. Email/password signup, separate user workspaces and per-user Gmail connections are not implemented.
- The supplied Docker configuration is local-only. Public hosting requires a chosen server/domain, HTTPS proxy, backups and access policy.
- Filename and text rules are indicators, not antivirus or proof that an email is safe. The `.eml` inspector does not execute attachments, visit URLs or verify SPF/DKIM/DMARC.

## Verification record

Verified on 26 October 2026:

- Dependency consistency: `python -m pip check` passed.
- Regression suite: **47 passed**, with two third-party deprecation warnings.
- Coverage includes dashboard login/navigation, API access controls, email-file inspection, OAuth transaction handling, model training and a real local desktop-agent delivery test.
- Compose configuration validation passed. Container build and runtime verification are in progress.
