# Run CyberShield with Docker Compose

Docker runs the API and dashboard together. It does not require activating a Python virtual environment. The desktop watcher still runs on the computer whose folders it monitors.

## Start locally

1. Start Docker Desktop in Linux-container mode. In PowerShell, `docker info` should show a server.
2. Open a terminal in this project directory. If you already ran the local setup, keep your existing `.env`. Otherwise run `python setup_local.py` once to generate access keys.
3. Run:

   ```powershell
   docker compose up -d --build
   docker compose ps
   ```

4. Open **http://127.0.0.1:8502**. Sign in using `CYBERSHIELD_API_KEY` from your local `.env`.
5. Check the backend at **http://127.0.0.1:8080/health**.

Docker uses different host ports from the local Python setup so both can coexist. The API communicates internally on port 8000; the dashboard uses the private Compose service address. The dashboard container receives neither the owner key nor the agent key: the user must sign in.

The database and Gmail tokens live in the named `backend-data` volume. Restarting or rebuilding containers preserves that volume. Docker starts with its own database; it does not automatically import your local database or model. The image excludes local credentials, data, environments, and model artifacts.

## Gmail (optional)

Place your Google **Web application** OAuth client configuration in the project's `credentials.json`. Register exactly `http://127.0.0.1:8080/callback` in Google Cloud for this Docker installation. Then run:

```powershell
docker compose -f compose.yaml -f compose.gmail.yaml up -d --build
```

The override mounts only that file read-only into the backend. It fails if the file is missing rather than creating a directory in its place. Use Gmail's connection controls in the dashboard to authorize. Use both `-f` arguments again when updating this Gmail-enabled installation.

## Desktop watcher

Keep the watcher on Windows, outside Docker. In its terminal:

```powershell
$env:BACKEND_URL = 'http://127.0.0.1:8080'
.venv/Scripts/python.exe agent.py
```

Use the same agent key as the Docker backend. This environment override affects that terminal only. Stop any previous watcher on the same queue before starting a new one.

## Useful commands

```powershell
docker compose ps
docker compose logs --tail 50 backend dashboard
docker compose restart
docker compose down
```

`down` stops containers and preserves the data volume. **Do not add `--volumes` or `-v` unless you intend to delete stored data.** Do not share resolved `docker compose config` output; it contains interpolated backend keys. Use `docker compose config --quiet` to validate without printing secrets.

## New email-file inspector

In **Scan email**, expand **Inspect an exported email (.eml)**. Upload a message exported from your mail client (maximum 700 KB), then select **Inspect email file**.

The inspector parses MIME email structure, inspects text and HTML links locally, compares From and Reply-To domains, and flags executable/disguised attachment filenames. Results include explanations and are logged under the manual source. Original uploaded files and attachment contents are not saved. The existing email-body retention setting still controls whether extracted text is stored.

This is explainable static inspection, not an external AI service or malware sandbox. It does not visit links, execute attachments, verify sender signatures, or prove an email safe. A different Reply-To domain may be legitimate.

## Hosting for other people

The supplied Compose deployment binds ports to this computer's loopback interface. Public hosting additionally needs a server, domain, HTTPS reverse proxy, backups, and an access policy. Set `DOCKER_BACKEND_URL`, `DOCKER_FRONTEND_URL`, and `DOCKER_GOOGLE_REDIRECT_URI` for your HTTPS domains, and configure the proxy accordingly. Keep one backend instance per database.

This version remains single-owner. Do not distribute the owner key as a substitute for separate user accounts. Multi-user signup requires per-user authorization and isolation of logs, agents, and Gmail tokens.

Startup order uses Docker Compose's documented [health-check dependencies](https://docs.docker.com/compose/how-tos/startup-order/).
