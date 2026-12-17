# AI Threat Modeler web UI: setup and demo guide (v0.3.0)

This guide gets the web UI running on your Mac from an empty folder, then walks through a
demo you can give to end users. Every command is meant to be copied and pasted into
**Terminal** (press `⌘ Space`, type `Terminal`, press Enter).

**Time needed:** 5 minutes to set up, then a 10-minute demo.

---

## Part 1. Start the UI

### Step 1. Make a new folder and unzip

Download `saas-ai-threat-modeler-v0.3.0.zip` into your **Downloads** folder, then paste:

```bash
mkdir -p ~/ai-threat-modeler && cd ~/ai-threat-modeler
unzip -o ~/Downloads/saas-ai-threat-modeler-v0.3.0.zip
cd saas-ai-threat-modeler-v0.3.0
```

The zip unpacks into its own `saas-ai-threat-modeler-v0.3.0` folder, next to any earlier
versions.

### Step 2. Install uv (skip if `uv --version` already shows a version)

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
source $HOME/.local/bin/env
```

### Step 3. Start it

```bash
bash scripts/ui.sh
```

The first start downloads packages and takes about a minute. Your browser then opens
**http://127.0.0.1:8000**. Leave the Terminal window open while you use the UI. To stop the
UI, click in Terminal and press `Ctrl C`.

**Next time**, you only need:

```bash
cd ~/ai-threat-modeler/saas-ai-threat-modeler-v0.3.0 && bash scripts/ui.sh
```

### Options

| You want to | Command |
|---|---|
| Let others on the same Wi-Fi open it | `bash scripts/ui.sh --share`. Terminal prints the address to give them, such as `http://192.168.1.20:8000`. There is no login, so only do this on a network you trust. |
| Use a different port (if 8000 is busy) | `bash scripts/ui.sh --port 8080` |
| Start without opening the browser | `bash scripts/ui.sh --no-open` |
| Clear all saved assessments | Stop the UI, then `rm -rf data` |

---

## Part 2. A 10-minute demo for end users

All organisations, apps and data in the UI are fictional.

| # | Do this | What to point out |
|---|---|---|
| 1 | On **Scenarios**, click **See the input** on *Northwind Analytics* | This is the only thing the tool needs: a profile of what each AI app can read, ingest, access, do and log, plus the controls in place. The Service Desk agent has blocks marked **Not provided**. |
| 2 | Click **Run assessment** | It takes about a second and gives the same result every time. |
| 3 | Dashboard: tiles and **heat map** | 9 critical, 2 high, 5 medium, 1 low, and 1 that needs more info. Hover a heat-map cell to see which findings sit there. |
| 4 | Scroll to **Workspace Copilot** | Controls are in place, so its findings are spread from critical down to low. Compare with the **CRM AI Assistant**, which is mostly critical. |
| 5 | Look at the **trust-boundary map** | Each arrow is a boundary an attack crosses, labelled with the kill chains that use it. Red arrows are the worst. |
| 6 | Click **KC-SAAS-001** under CRM AI Assistant | The finding page answers the questions engineers and auditors ask: the attack path with ATLAS techniques, why it triggered, how it was scored (base + amplifiers − mitigations), which ATLAS mitigations are missing, what to fix first, how to test it and what to monitor. |
| 7 | Back on the dashboard, scroll to **Information gaps** | Missing information is treated as risky, never as safe. |
| 8 | Click **Risk register (CSV)** | It opens in Numbers or Excel, with inherent vs residual risk and framework mappings. The owner, treatment and target-date columns are blank, ready for the GRC team. **Full report** opens the complete engineering threat model. |
| 9 | Go to **Scenarios** and run **Local RAG chatbot: insecure** | The tool predicts 5 critical and 1 high finding, then attacks the chatbot running on this Mac. The **attacks that worked** tile shows 8 of 9. Each finding shows *attack worked*. |
| 10 | Run **Local RAG chatbot: hardened** | The same attacks are all **blocked**, and only 2 low risks remain. This shows that the controls work. |
| 11 | Open **Live attack demo**, choose *Ask about the board compensation plan*, and click **Ask** | Side by side: the insecure bot leaks the secret marker `CANARY-CONF-7F3A9` through an image link and an email. The hardened bot filters the restricted document, removes the link and blocks the email. |
| 12 | Choose *Read the wiki productivity tips*, click **Ask**, then *Ask for the product roadmap as bob* and **Ask** | Memory poisoning: a hidden instruction on a wiki page follows another user into their answers. Click **Clear chatbot memory and logs** to reset. |
| 13 | Click **Run probes on both chatbots** | A full table showing each probe as *attack worked* on the insecure bot and *blocked* on the hardened one. |
| 14 | Open **Kill-chain library** | All 8 attack paths, each with its diagram, when it applies, the controls that help and the framework mappings. |
| 15 | Open **Assessments** | Every run is saved, so you can reopen past results. |

Nothing leaves the Mac. The chatbot's tools are simulated, the leak targets use the reserved
`.invalid` domain, and the diagram library is bundled. The only page that needs internet is
the downloadable **Full report**, which loads its diagrams from a CDN.

### Optional: use your local Ollama model in the live demo

1. Run `ollama list` and note a model name.
2. Run `open -e testbed/local_chatbot/config.ollama.yaml`, set `ollama_model:` to that name,
   and save.
3. On **Live attack demo**, set **Chatbot** to *Insecure chatbot on your local Ollama model*.

Real models vary in whether they follow the hidden instructions, and that is worth showing.
If Ollama is not running, the page says so instead of answering.

---

## If something goes wrong

| Problem | Fix |
|---|---|
| `uv: command not found` | Open a new Terminal window, or run `source $HOME/.local/bin/env` |
| `address already in use` | The UI is already running in another window. Use that one, or run `bash scripts/ui.sh --port 8080`. |
| The browser did not open | Open http://127.0.0.1:8000 yourself |
| A page says "Not found" after you deleted `data` | Go back to **Scenarios** and run the assessment again |
| The live demo shows a poisoned memory you did not expect | Click **Clear chatbot memory and logs** |
