# Free deployment (no card-funded services)

Not yet verified on a real machine: the Docker build has been checked only by reading the files and by running the same code layout locally (this build sandbox has no Docker daemon). Do a dry run on the target machine at least a day before the demo.

## Option 1: Oracle Cloud Always Free VM (recommended: it keeps its disk and never sleeps)
1. Create an Always Free Ubuntu VM (Ampere A1 or AMD micro). Open ports 80 and 443 in the VCN security list and in `ufw`/iptables.
2. `sudo apt install -y docker.io docker-compose-v2 git && sudo usermod -aG docker $USER` and re-login.
3. Copy the project to the VM (`scp` the zip, `unzip`).
4. Point a free DNS name at the VM (DuckDNS gives `name.duckdns.org`). Caddy then gets a certificate by itself.
5. `VERITRACE_HOST=name.duckdns.org docker compose up -d --build`
6. Create the first administrator: `docker compose exec backend python manage.py add-user --username admin --role admin`, then sign in.
7. Optional free model: put `VERITRACE_AI=on`, `VERITRACE_LLM_PROVIDER=groq`, `VERITRACE_LLM_API_KEY=...` in a `.env` file next to docker-compose.yml. Use `VERITRACE_AGENT_RECORD`/`REPLAY` so the demo does not depend on the free quota (RUNBOOK).
8. Back up: `docker compose exec backend python backup.py` and copy the result off the VM.

## Option 2: Northflank Sandbox
Two services from the two Dockerfiles, one volume mounted at `/data` for the backend. Set the same environment variables. Check the current free-tier limits before relying on it.

## Avoid for the live demo
Platforms that sleep after idle time or lose their disk (Render free, Koyeb free): the first request is slow and local data can vanish.

## Fallback if hosting fails
Run locally (`RUNBOOK.md`, "Run it") and show the recorded demo video. The product is the same code.
