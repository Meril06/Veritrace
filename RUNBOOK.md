# VERITRACE Runbook: every step, in plain words

This guide has four parts. Do them in order.

- Part A: run VERITRACE on your own computer.
- Part B: get ready for the hackathon.
- Part C: put it on the internet so other people can open it.
- Part D: what to build next to turn it into a real product.

How to read the steps: a grey box is something you type in the **terminal** (the black window where you type commands). Type it exactly, then press **Enter**. Lines that start with `#` are notes to you. Do not type them.

Windows users: open **PowerShell**. Mac and Linux users: open **Terminal**. Where the commands differ, both are shown.

---

## PART A. Run it on your computer

### What is VERITRACE?
It is a small helper for security teams. You give it evidence (an email, a list of sign-ins). It checks the evidence with fixed rules, tells you what it thinks happened and how sure it is, and suggests safe fixes. A person has to approve each fix. All the data is pretend (synthetic). It never touches real systems.

It has two parts that run at the same time:
- the **backend** (the brain; it stores things and does the checking), and
- the **frontend** (the website you look at).

### Step A1. Install the three tools you need
You only do this once.

1. **Python 3.11 or newer.** Go to python.org, download it and install it. On Windows, tick the box "Add Python to PATH" during install.
2. **Node.js 18 or newer.** Go to nodejs.org and install the "LTS" version.
3. **Check they work.** In the terminal type:

```
python --version
node --version
```

You should see two version numbers. On some Macs the first one is `python3 --version`. If you see "not found", the install did not finish. Close the terminal, open it again, and retry.

### Step A2. Unzip the project
1. Right-click `veritrace-full-project.zip` and choose "Extract all" (or double-click it on a Mac).
2. You get a folder called `veritrace`. Remember where it is, for example your Desktop.
3. In the terminal, go into it:

```
cd Desktop/veritrace
```

Change `Desktop` if you put it somewhere else.

### Step A3. Start the backend (the brain)
Open **terminal window 1**. Type these one at a time.

```
cd backend
python -m venv .venv
```
This makes a private box for the project's Python tools so they do not mix with other things on your computer.

Now switch the box on:

```
# Mac or Linux:
source .venv/bin/activate

# Windows PowerShell:
.venv\Scripts\Activate.ps1
```
You will see `(.venv)` at the start of the line. That means the box is on.

(If Windows says scripts are blocked, type `Set-ExecutionPolicy -Scope Process Bypass` and try again.)

Install the tools it needs, then start it:

```
pip install -r requirements.txt
uvicorn app.main:app --port 8000
```

Wait. You should see the words `Uvicorn running on http://127.0.0.1:8000`. **Leave this window open.** If you close it, the app stops.

**Important, first time only.** Look just above that line. It says something like "created user admin. The password is saved in ...initial-admin-password.txt". Open that file (it is in `backend/data/`). The long text inside is your admin password. Copy it.

### Step A4. Start the frontend (the website)
Open a **second terminal window** (terminal window 2). Do not close window 1.

```
cd Desktop/veritrace/frontend
npm install
npm run dev
```

`npm install` takes a minute the first time. Then you will see `Local: http://localhost:5173/`. **Leave this window open too.**

### Step A5. Open it and sign in
1. Open your web browser and go to **http://localhost:5173**
2. Type username `admin` and the password from the file in step A3.
3. You are in. You should see the Command Centre.

### Step A6. Make your own account (optional)
- On the login page, click the **Create workspace** tab. Choose a username and a strong password (the checklist shows what is needed). This makes your own private space.
- To add another person as admin yourself, in terminal window 1 (with `(.venv)` on, inside `backend`), type:

```
python manage.py add-user --username vijay --role admin
```
It asks you to type a password. Roles are `viewer` (can only look), `analyst` (can investigate), `approver` (can approve fixes) and `admin` (can manage people).

### Step A7. Try the demo (this is what you show people)
**Demo 1: a phishing email**
1. Click **Services** in the left bar.
2. Under "Phishing Investigation & Response" click **Request this service**.
3. Click a sample button, for example the invoice one. Click **Request service**.
4. The service stops and asks for missing evidence. Type your name and a reason (at least 20 letters, for example "The customer cannot send these logs this week") and click **Continue without it**.
5. It stops again at "approval". Open **Response and approvals**. Approve each action with a different name than the one who proposed it. The rule is: nobody approves their own idea.
6. Go back and click **Continue the service**. It runs the fixes in a pretend sandbox, checks them, and writes a report.
7. Open the **Report** tab. You can view it as a page, a PDF, or data.

**Demo 2: a suspicious sign-in**
1. Services, then "Suspicious Sign-in Investigation & Response", then **Request this service**.
2. Click **Sign-in: suspected takeover**, then **Request service**.
3. Repeat the same steps. This time the actions are things like "end this person's open sessions".
4. Try **Sign-in: travel with a VPN** too. It should NOT call this an attack. That is the point: it does not cry wolf.

**Demo 3: the Simulation Lab and Evaluation pages**
- **Simulation Lab** runs made-up cases of different difficulty.
- **Evaluation** runs six test cases and shows the real score, including the ones it got wrong. Honesty is the selling point.

**Demo 5: autonomy tiers (the "firm" demo)**
1. On the Command Centre, find **Firm performance**. Click **Switch to tiered** (administrators only).
2. Run the phishing demo again. Now six of the seven fixes are approved by the policy `policy:autonomy-v1`; only the medium-risk "quarantine file" waits for a person.
3. Open the service's **Case agent** tab. "Human effort on this case" shows human decisions against what the same case needed with no autonomy.
4. Try the **conflicting evidence** sample: the explanation is only "Supported", so a person decides everything. That is the point: people only where judgment is needed.

**Demo 4: the case agent**
1. Open any service and click the **Case agent** tab. You see the briefing, with every claim marked Verified or Rejected, and every step the agent took.
2. To let a real model drive (optional), see "Free model setup" in Part B. The badge changes from "Rule planner" to the model name. If the model fails, the run falls back to the rule planner and says so.

### Step A8. Stop everything
In each terminal window press **Ctrl + C**. Your data stays saved in `backend/data/`.

### If something goes wrong
| What you see | What to do |
|---|---|
| `python: command not found` | Try `python3`. Or reinstall Python and tick "Add to PATH". |
| `Address already in use` | Something else uses that port. Close it or change `--port 8000` to `--port 8001` (then also change the proxy line in `frontend/vite.config.ts`). |
| The page is blank or says it cannot reach the server | Check terminal window 1 is still running and shows no red error. |
| "Too many requests" | Wait one minute. It is the speed limit that protects the app. |
| You forgot the admin password | In window 1 with `(.venv)` on: `python manage.py reset-password --username admin` |
| You want to start over with empty data | Stop everything, delete the `backend/data` folder, start again. |

---

## PART B. Get ready for the hackathon

Do these in order, the day before.

1. **Do the full demo three times** (demo 1, 2 and 3 above) until you can do it without looking.
2. **Test the roles.** Make four users (`viewer`, `analyst`, `approver`, `admin`). Sign in as each and try something not allowed (for example, a viewer trying to create an incident). You should see a clear "not allowed" message. Try typing `/admin` as a non-admin: it must say "Administrators only".
3. **Test it on your phone.** Open `http://YOUR-COMPUTER-IP:5173` on a phone on the same Wi-Fi. (Run the frontend with `npm run dev -- --host` so other devices can connect.) Check nothing looks broken.
4. **Test Docker once** (Part C steps C1 to C4). It has never been built on a real machine, so find any problem now, not on stage.
5. **Try the AI brief only if you want it.** In window 1, stop the backend, then start it again like this:
   - Mac or Linux: `VERITRACE_AI=on ANTHROPIC_API_KEY=your-key uvicorn app.main:app --port 8000`
   - Windows PowerShell: `$env:VERITRACE_AI="on"; $env:ANTHROPIC_API_KEY="your-key"; uvicorn app.main:app --port 8000`
   Then open an incident's Investigation page and click **Draft with AI**. If it does not work, switch it off by starting without those two words. The app works fine without it.
   **Free model setup (no payment).** The case agent also works with free-tier providers. Example with Groq (create a free key on the provider's site first):
   - Mac or Linux: `VERITRACE_AI=on VERITRACE_LLM_PROVIDER=groq GROQ_API_KEY=your-key VERITRACE_LLM_DAILY_BUDGET=300 uvicorn app.main:app --port 8000`
   - Windows PowerShell: `$env:VERITRACE_AI="on"; $env:VERITRACE_LLM_PROVIDER="groq"; $env:GROQ_API_KEY="your-key"; $env:VERITRACE_LLM_DAILY_BUDGET="300"; uvicorn app.main:app --port 8000`
   Other providers: `cerebras`, `gemini`, `github`, `openrouter`, or `ollama` (a model running on your own computer, fully free). Each uses its own key variable (`CEREBRAS_API_KEY`, `GEMINI_API_KEY`, `GITHUB_TOKEN`, `OPENROUTER_API_KEY`) or the general `VERITRACE_LLM_API_KEY`. If the default model name is rejected, set `VERITRACE_LLM_MODEL` to one from the provider's list. Checked on 28 Nov 2026: Groq's `llama-3.3-70b-versatile` was scheduled for removal on 16 Aug 2026 and Cerebras's `llama-3.3-70b` was deprecated on 16 Feb 2026, so the Groq and Cerebras presets now default to OpenAI's open-weight model `gpt-oss-120b` (the replacement both providers name). The `gemini` and `openrouter` default model names could not be checked, so set `VERITRACE_LLM_MODEL` yourself for those. Tool-calling support for each model is not confirmed until your first real run. Free-tier limits change, so check them; the daily budget setting stops the app from using up your quota.
   **Record a run so the demo never depends on Wi-Fi or rate limits.** Do one good run with `VERITRACE_AGENT_RECORD=./recordings` added. Before the demo, start the backend with `VERITRACE_AGENT_REPLAY=./recordings` and no key. The same sample case then replays that recorded model run. The screen says "Replayed recording", and the verifier still checks every claim and action again.
6. **Make a backup plan.** Take screenshots of every demo step. Record your screen once while doing the demo. Put the zip, the screenshots and the video on a USB stick and in cloud storage. If the Wi-Fi dies, you still have a show.
7. **Write your pitch on one page.** Use `docs/demo-script.md` as the base. Say these things out loud:
   - "The data is synthetic. Nothing touches a real system."
   - "An AI case agent does the investigation. Deterministic rules verify every claim and action it makes, so every answer is traceable."
   - "Nothing risky runs without a named person approving it, and nobody approves their own idea. In tiered mode a named policy may approve only low-risk, reversible actions backed by strong evidence; every such approval is audited and can be undone."
   - "Here are the real scores, including the failures."
   - "We reviewed security ourselves. It has not had an outside audit."
8. **Practise answering the hard questions.** Judges will ask: Where is the AI? (Answer: the case agent runs the investigation; the rules verify it; with no model the same tools run on a rule planner.) How would it work on real data? (Answer: Part D.) What if it is wrong? (Answer: it shows how sure it is, what evidence is missing, and a human decides.)
9. **On the day:** charge your laptop, bring the charger, start both windows 10 minutes early, sign in, and open the demo page before you walk up.

---

## PART C. Put it on the internet (a demo server)

This uses Docker, which packs the app into boxes that run the same everywhere.

### Step C1. Get a small computer on the internet
1. Rent a small Linux server (a "VPS") from any provider. The cheapest size with 1 to 2 GB memory is fine.
2. Choose Ubuntu as the system. Note its IP address (like `203.0.113.5`).
3. Buy or use a domain name (like `veritrace.yourname.com`). In the domain's settings, make an **A record** that points the name to the server's IP address. Wait about 10 minutes.

### Step C2. Install Docker on the server
Connect to the server (`ssh root@203.0.113.5`), then type:

```
curl -fsSL https://get.docker.com | sh
```
Check it worked:
```
docker --version
docker compose version
```

### Step C3. Copy the project to the server
On your own computer (not the server), in the folder that holds the zip:

```
scp veritrace-full-project.zip root@203.0.113.5:/root/
```
Then on the server:
```
apt install -y unzip
unzip veritrace-full-project.zip
cd veritrace
```

### Step C4. Start it
```
VERITRACE_HOST=veritrace.yourname.com docker compose up -d --build
```
The first time takes several minutes while it builds. When it finishes, check:
```
docker compose ps
```
Both `backend` and `web` should say "running". Open `https://veritrace.yourname.com` in your browser. The padlock appears by itself: Caddy gets the certificate automatically. (Ports 80 and 443 must be open on the server's firewall.)

To test on your own laptop first, run `docker compose up --build` with no host and open `https://localhost` (the browser will warn about the certificate; that is normal for localhost).

### Step C5. First sign-in on the server
```
docker compose logs backend | grep -i password
```
It prints where the admin password is saved. Show it with:
```
docker compose exec backend cat /data/initial-admin-password.txt
```
Sign in as `admin`, then **change the password right away** (Administration page). Then delete the file:
```
docker compose exec backend rm /data/initial-admin-password.txt
```

### Step C6. Add people
Public sign-up is closed on the server on purpose. Add people like this:
```
docker compose exec backend python manage.py add-user --username anna --role analyst
```
It asks for a password. Turn on **two-step sign-in** for admins (Administration page, the Two-step section).

### Step C7. Update, back up, and stop
- **Update** (after you get a new zip): unzip over the folder and run the `docker compose up -d --build` line again.
- **Back up** (do it every day you care about the data):
  ```
  docker compose exec backend python backup.py /data/backups
  docker compose cp backend:/data/backups ./backups
  ```
  Then copy `./backups` to a different place, like your laptop or cloud storage. A backup on the same server is not a real backup.
- **Stop:** `docker compose down` (your data stays). Do not add `-v`; that deletes the data.

### Step C8. Three rules for the server
1. Never set `VERITRACE_AUTH=off` on a server. It would make everyone an admin.
2. Only use pretend (synthetic) data. This is a prototype.
3. Keep the server updated: `apt update && apt upgrade -y` once a week.

---

## PART D. What to build to make it a real product

Think of it as five levels. Do not skip ahead.

### Level 1. Safe enough for a first pilot (about 1 to 2 months)
1. **Outside security review.** Ask a security person or a company to test it. Fix what they find. Why: you have only checked your own work.
2. **A real database (PostgreSQL).** Today each organisation is a small file. A real database handles many users at once and has proper backups.
3. **Email.** Add invitation emails and "forgot password" emails, so you never fix passwords by hand.
4. **Company sign-in (SSO).** Let people sign in with Google, Microsoft or Okta. Companies will not accept a new password for every tool.
5. **Required two-step sign-in** for every admin.
6. **Automatic checks (CI).** Every time you change code, a robot runs all tests and the security scans. You already have the tests; this just makes them automatic (GitHub Actions is free).
7. **Secrets in a safe place.** Keep keys and passwords in a secret manager, not in files or on the command line.
8. **Watching it.** Send logs to one place and set alerts for errors and for failed sign-ins.

### Level 2. Real data comes in (about 2 to 3 months)
1. **One real connection first.** Pick one source, for example Microsoft 365 sign-in logs or a mail gateway. Make VERITRACE pull from it instead of file uploads. One working connection beats five half ones.
2. **Handle big files and many records.** Process in the background with a job queue so the page never freezes.
3. **Keep and delete data properly.** Decide how long evidence is kept, and build a "delete this customer's data" button. Write it in a privacy policy.

### Level 3. Real actions (about 3 to 6 months)
1. **Today fixes only change a pretend sandbox.** Making them real is the most dangerous step.
2. Start with the safest one, like "tell the user" (an email), then "end sessions", and only later "block" or "suspend".
3. Every real action needs: the customer's own permission and credentials, a "dry run" that shows what would happen, an undo, and the same rule that nobody approves their own idea.

### Level 4. Smarter, still honest (any time after Level 1)
1. **Real AI for writing, not for deciding.** Keep the rules as the source of truth. Let AI write the plain-language summary and suggest what evidence to ask for. Always label it "AI-drafted".
2. **More services:** file triage, general incident investigation. Copy the pattern of the sign-in service: an analyzer, rules, five explanations, actions, tests.
3. **Real tests on real cases.** Today six made-up cases test it. Ask a friendly company for old, anonymised incidents with known answers and measure again. Publish the score, including the failures.

### Level 5. Run it as a business
1. Many customers on one system, with proof that one can never see another's data.
2. Billing, usage limits and an admin panel for you.
3. Terms of service, privacy policy, and (if customers ask) a security certificate such as SOC 2. Talk to a lawyer before taking real customer data.
4. A status page, support email, and a plan for what you do when something breaks at 3 a.m.

### The order to do things in
1. This week: Part A and B. Win the hackathon.
2. Next: Part C so people can try it, and Level 1.
3. Then: one real connection (Level 2) and one friendly pilot customer.
4. Only after that: real actions (Level 3) and AI writing (Level 4).

---

## Quick reference

| I want to... | Do this |
|---|---|
| Start the backend | `cd backend`, switch on `.venv`, `uvicorn app.main:app --port 8000` |
| Start the website | `cd frontend`, `npm run dev`, open http://localhost:5173 |
| Run all tests | `cd backend`, `.venv` on, `python -m pytest -q` |
| Add a user | `python manage.py add-user --username NAME --role analyst` |
| List users | `python manage.py list-users` |
| Reset a password | `python manage.py reset-password --username NAME` |
| Turn off someone's two-step | `python manage.py reset-mfa --username NAME` |
| Disable a user | `python manage.py disable-user --username NAME` |
| Load sample incidents | `python seed_demo.py` (local only) |
| Back up | `python backup.py /path/to/folder` |
| Run on a server | `VERITRACE_HOST=your.domain docker compose up -d --build` |
| Read the security notes | `SECURITY.md` |
| Read the demo script | `docs/demo-script.md` |

## Demo 6: client portal and firm desk
1. Admin > create a user with role `client`, display name "Acme". Sign in as that user in a second window: only "My cases" appears.
2. Open a case from the portal, upload the sample .eml. Watch the stages move.
3. As staff open Firm desk: the queue shows only cases needing a person; "View as client" previews Acme's view.

## Demo 7: suspicious script triage
1. Services > "Suspicious File Triage & Response". Upload `samples/malicious-script/update_helper.ps1`.
2. Case agent tab: findings for download, run-built-text, persistence, defense evasion and the download-and-run chain; H-A and H-D strongly supported; a quarantine proposal for the file's hash that needs a named approver. Say: "the file was read as text and never run".
3. Then upload `samples/admin-script/backup_logs.ps1` as a new case: H-C (ordinary administration) supported, no actions proposed. This shows it does not cry wolf on a normal scheduled job. Its persistence technique still raises a finding, which is a published limitation.


## Demo 8: firm in a day and the weekly report
1. Sign in as an analyst or admin, open **Firm in a day** and click **Run the day**. About two seconds later twenty synthetic cases exist.
2. Read the three counts, then open **Firm desk**: it lists only the cases that need a person. Approve one on its Response page to show a named person deciding.
3. Under Clients on the Firm desk, open **Weekly report** for a customer. It shows cases opened and closed, protective steps applied or in review, the median time to report, and what the firm did not know.
4. A customer login sees only its own report at **Weekly report**; the server refuses it the other pages.

The simulation never approves anything. Synthetic customers answer requests for more evidence: most say they cannot send it, and one in five never replies. Running it again adds twenty more cases with different evidence.
