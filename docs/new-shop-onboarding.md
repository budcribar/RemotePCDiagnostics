# New Shop Onboarding Guide — Remote PC Diagnostics (RPCD)

Welcome to **Remote PC Diagnostics (RPCD)**. This guide walks a new repair shop from signing up in the Portal to enrolling your first PC, running a full service, and sharing branded reports and QR certificates with your customers.

---

## Quick Overview: The 5-Step Flow

```mermaid
flowchart LR
    A["1. Set up your shop\n(Branding & Tests)"] --> B["2. Enroll your first PC\n(Installer or Invite)"]
    B --> C["3. Run a Service\n(Check → Fix → Verify)"]
    C --> D["4. Publish & Share\n(Reports & QR Cert)"]
    D --> E["5. Track & Compare\n(Benchmarks & History)"]
```

---

## Before You Start: What Each Plan Includes

| Plan | Best for | Key capabilities |
| :--- | :--- | :--- |
| **14-Day Trial** | Evaluating the full platform | Includes all features below during your trial. |
| **Bench** | Walk-in bench diagnostics & repair | RPCD Agent installer, automated checks, guided repairs with Undo, Service workflow, intake & service reports. |
| **Shop** | Branded customer deliverables | Everything in Bench + **Shop branding & logo**, **branded QR Hardware QA Certificates**, custom **Test defaults**, and team seats. |
| **Pro** | Bench + remote customer support | Everything in Shop + **live remote sessions** from the Portal and **Customer PC Invites** (no key to type). |
| **MSP + AI** | Managed fleets & automation | Everything in Pro + **AI / MCP integration**, **webhooks**, fleet **Needs Attention** alerts, and **Trends**. |

---

## Step 1: Set Up Your Shop in the Portal

1. **Create your shop account** at the RPCD Portal (`https://remotepcdiagnostics.com`) and complete the quick setup wizard:
   - Choose your **Shop name** and **Shop code** (used to link enrolled PCs to your shop).
   - Add your **logo**, **phone**, **email**, **website**, **address**, and optional **warranty footer**.
   > [!TIP]
   > Shop branding is managed once in the Portal under **Shop → Branding** and automatically synced to every enrolled PC and every hosted report/certificate. You never have to enter branding or API keys on individual customer PCs.

2. **Invite your technicians** *(Shop plan and up)*:
   - Open **Shop → Team** and send invites for your bench or remote technicians.

3. **Review your Test Defaults** *(optional — works out of the box)*:
   - Open **Shop → Tests** to see the presets your technicians can pick when starting a service (for example, quick intake vs. full bench QA with stress tests and hands-on hardware checks).
   - Any changes sync automatically to online PCs right away (and to offline PCs the next time they connect).

---

## Step 2: Enroll Your First PC

You have two ways to add a computer to your shop, depending on whether the PC is on your bench or with a customer:

### Option A: PC is on your bench (All paid plans)
1. In the Portal, open **Shop** (or click **Download installer** from the empty **Computers** page).
2. Download your shop's pre-configured **RPCD Installer** (choose **x64** for Intel/AMD or **ARM64** for Snapdragon; Linux `.deb` packages are also available).
3. Run the installer on the bench PC. It installs both the **RPCD app** and the **RPCD Agent** service and automatically enrolls the PC with your shop — no API keys or shop codes to type.
4. Return to **Computers** in the Portal — the PC appears online automatically.

### Option B: PC is with a remote customer *(Pro plan and up)*
1. Open **Computers** in the Portal and click **Invite a computer**.
2. Optionally link the invite to a **Customer** record and enter the customer's email address.
3. In the email preview:
   - Click **Send email** to email the branded install link directly to your customer, **or**
   - Click **Copy link** to paste the one-click install link into your own ticket system, SMS, or chat.
4. Your customer runs the single installer (no key to type). As soon as it finishes, the PC appears in your **Computers** list.

> [!NOTE]
> **How permissions work (Restricted Mode vs. Agent):**
> The RPCD desktop app always runs as a standard user and never elevates itself. Administrator-only checks and repairs (such as Windows image repair, driver fixes, and service adjustments) run through the **RPCD Agent** service.
> - If you see **Restricted Mode** in the top bar, click it to see why and click **Start Agent** (if the service is stopped) or **Turn on Admin Repair Mode** (on desktop installs).
> - The Microsoft Store edition never prompts for UAC elevation; install the RPCD Agent alongside it if you need admin repairs or shop publishing.

---

## Step 3: Run Your First Service

The **Service** page is the main technician workflow. It runs checks, lets you approve fixes, handles restarts automatically, and verifies results in one pass.

1. **Open RPCD** either directly on the bench PC or by clicking **Start session** on the PC's card in the Portal's **Computers** page.
2. On the **Dashboard**, click **Start a service** (or open **Service** in the left sidebar).
3. **Step 1 — Check:**
   - Pick a preset (each preset shows how many tests it runs and what categories it covers: hardware & OS checks, deep scans, stress tests, hands-on bench tests, performance benchmark).
   - Click **Modify** if you want to tick or untick specific tests for this PC only (this won't change your shop defaults).
   - Click **Start check**.
   - **Hands-on tests:** If your preset includes bench tests that need a person (keyboard, display, USB ports, charger, audio, etc.), the sidebar badge switches to **Waiting for you** and a banner appears on every page linking directly to the test. Once you answer it, click **Back to service** — the service continues automatically.
4. **Step 2 — Review & Fix:**
   - Review the **Intake Report** (you can **View**, **Save to this PC**, or **Publish to portal** right from Step 2 to share a before-repair estimate with the customer).
   - **What RPCD can fix:** Tick or untick the recommended repairs. High-risk or non-undoable items are clearly badged.
   - **Needs you:** Items that require manual technician action (hardware replacement, BIOS setting, etc.) have a **Details** link (with a **← Back to service** button) and a **Test again** button once fixed.
   - Click **Fix** (or **Make the reports** if no automated fixes are ticked). RPCD applies the approved fixes, re-runs checks, and captures an after-service benchmark comparison if enabled.
5. **Step 3 — Reports & Certificate:**
   - Review the before/after summary and any changes applied.
   - Every reversible fix is recorded in **History** (and inside **View** on the Service report) so you can **Undo** any change if needed.

---

## Step 4: Publish & Share Reports and QR Certificates

From **Step 3 (Reports)** — whether you are sitting at the bench PC or working in a remote Portal session — you have two clear options for each deliverable:

- **Save to this PC**: Saves a standalone HTML file locally (or downloads it to your browser in a remote session).
- **Publish to portal**: Uploads the report directly to your shop's Portal and returns a shareable link with a **Copy link** button.

Each deliverable keeps its own link:
1. **Intake Report** *(Step 2)* — before-repair findings for customer approval.
2. **Service Report** *(Step 3)* — complete before/after summary of checks, repairs, and benchmark improvements.
3. **Hardware QA Certificate** *(Step 3, Shop plan and up)* — click **Make a QA certificate**, then **Publish to portal** to generate a branded 1-page certificate with a scannable **QR verification code**.

### Managing & Sharing Reports in the Portal
1. Open **Shop → Certificates** (or `/shop/reports`).
2. Click any report title to open its public verification page, or click **Copy link** on any row to copy the full shareable URL (including its verification code) for your invoice, email, or ticket.
3. If you saved a QA certificate offline on a bench PC, you can also upload the `.html` or `.json` file at the top of **Shop → Certificates** to brand and publish it — the confirmation banner links directly to the new certificate with a **Copy link** button.

---

## Step 5: Ongoing Shop Workflow

- **Benchmarks (`/benchmarks`):** Enrolled PCs automatically upload benchmark passes so you can compare before/after performance and rank machines across your shop.
- **History & Undo (RPCD app):** Every automated change made by RPCD is logged with before/after values and one-click **Undo** (on paid plans).
- **Needs Attention & Trends *(MSP + AI plan)*:** Monitor recurring alerts, disk/battery wear, and performance trends across your managed fleet, and configure **Webhooks** under **Shop → Webhooks** to push events to your PSA/ticketing system.

---

## Quick Troubleshooting Checklist

| Symptom | What to do |
| :--- | :--- |
| **Publish to portal** isn't shown on a local PC | Ensure the **RPCD Agent** is installed and running, and the PC is enrolled with your shop. |
| **Restricted Mode** badge in the top bar | Click the badge to see why and click **Start Agent** or **Turn on Admin Repair Mode** (not available in the Store edition without the Agent). |
| QR certificate publish says **Shop plan required** | Branded QR certificates require the **Shop** plan or higher (included in the 14-day trial). Upgrade under **Plans**. |
| Customer invite email can't be sent | Click **Copy link** in the invite preview and send the link via your own email or ticketing tool. |
| Service seems paused on a bench test | Look for the **Waiting for you** badge on **Service** in the sidebar or click **Go to test** in the top banner. |
