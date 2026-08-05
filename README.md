<div align="center">
  <img src="logo.png" alt="Recon_Forge Logo" width="400" />
</div>

---

<div align="center">
  <h1>🛡️ Recon_Forge 🛡️</h1>
  <p><strong>A Modern, High-Performance, Context-Driven Reconnaissance Framework for Bug Bounty Hunters</strong></p>
</div>

---

## 📖 Overview
**Recon_Forge** is an advanced, blazing-fast orchestration framework written in Python (`asyncio`) designed specifically for bug bounty hunters and penetration testers. Unlike monolithic Bash scripts, Recon_Forge leverages asynchronous execution to pipeline industry-standard tools (Subfinder, Katana, KXSS, etc.) intelligently. 

It handles the entire reconnaissance lifecycle: from initial subdomain discovery and DNS resolution to deep web crawling, JavaScript analysis, and vulnerability scoring—all while streaming millions of data points straight to disk without exhausting your machine's memory.

---

## ✨ Philosophy & Advantages

Why use Recon_Forge over existing Bash-based automation tools like `ReconFTW` or `Osmedeus`?

1. **Python `asyncio` Core**: Bash scripts struggle with complex data structures, parallel task management, and proper error handling. Recon_Forge runs tasks concurrently, manages timeouts, and handles exceptions gracefully without leaving zombie processes consuming CPU.
2. **Real-time Memory Efficiency (Streaming)**: Crawlers like Katana and GAU can output hundreds of millions of URLs. Recon_Forge catches this stdout directly, filters it in chunks (identifying JS files, endpoints, and parameters), and streams it to your disk in real-time. This prevents OOM (Out of Memory) crashes, making it perfect for cheap VPS servers.
3. **Centralized Data Context (`ReconContext`)**: Tools don't just blindly read and write to text files. Discovered assets (subdomains, IPs, URLs) are managed by a centralized Python state. This deduplicates data on the fly, meaning the output of Katana is perfectly synchronized with the output of Waybackurls for the next stage of the pipeline.
4. **Smart Filtering & Prioritization**: Recon_Forge isn't just a "dumb" collector. It actively applies Regex patterns during the crawl to separate high-value assets (`js.txt`, parameters, endpoints), allowing you to begin manual hunting before the automated scan even finishes.
5. **Modular Architecture**: Want to add a new tool? You don't need to rewrite thousands of lines of Bash. Just drop a new Python class into the `modules/` directory and it automatically integrates into the pipeline.

---

## 📥 Inputs & Outputs: What it Takes vs. What it Gives

### What it Takes (Inputs):
- **Single Domains** (e.g., `example.com` for full subdomain enumeration).
- **Specific Targets** (e.g., `app.example.com` to skip subdomain scanning and jump straight to deep crawling).
- **Target Files** (`targets.txt` containing a mix of wildcards, specific domains, and URLs).

### What it Gives You (Outputs):
Recon_Forge processes this initial seed and generates a clean, highly actionable directory for the target (`output/<target_domain>/`), providing:
- **`subdomains.txt`**: Complete list of unique subdomains (Subfinder, Amass).
- **`alive_domains.txt`**: Only subdomains that resolved and responded to HTTP/S probing (DNSx, Httpx).
- **`allurls.txt`**: The massive deduplicated crawl list (Katana, GAU, Waybackurls).
- **`js.txt`**: Strictly `.js`, `.jsx`, `.ts` files extracted for source-code review.
- **`endpoints.txt`**: API endpoints and routes discovered during crawling and JS analysis.
- **`params.txt`**: URLs containing parameters (ideal for SQLi, XSS, SSRF hunting).
- **`priority_targets.txt`**: Highly suspicious URLs flagged by the built-in Scoring Engine.
- **`vulnerabilities.json`**: Identified vulnerabilities (from KXSS, ..etc).

---

## 🛠️ Prerequisites & Installation

Recon_Forge requires **Python 3.8+** and **Go**. Ensure `$GOPATH/bin` is added to your system `$PATH`.

### 1. Install Required Go Tools
You must install these industry-standard tools to power the engine:

```bash
# Subdomain Enumeration
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/owasp-amass/amass/v4/...@master

# DNS Resolution & HTTP Probing
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Crawling & URL Discovery
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest

# Vulnerability Scanning & XSS
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/Emoe/kxss@latest
```

### 2. Clone & Install Python Dependencies
```bash
git clone https://github.com/yourusername/Recon_Forge.git
cd Recon_Forge
pip install -r requirements.txt
```

---

## ⚡ PRO TIP: Maximize Subdomain Enumeration with API Keys
To get the absolute best results out of Recon_Forge, you **must** configure API keys for `subfinder`. By default, Subfinder uses passive sources, but adding API keys unlocks premium datasets (Shodan, Censys, SecurityTrails, Chaos, Github, etc.), resulting in massively larger target scopes.

1. Locate or generate your Subfinder configuration file (usually `~/.config/subfinder/provider-config.yaml`).
2. Add your API keys for the respective services.
3. Recon_Forge automatically leverages Subfinder, and because of your keys, your initial asset discovery will be drastically better!

---

## 🚀 Usage, Flags, and Options

```text
usage: main.py [-h] -t TARGET [-mode {wild,wildcard,domain,specific,auto}]
               [-c CONFIG] [-v] [-o OUTPUT] [--max-concurrent MAX_CONCURRENT]
               [--js]

Recon Forge - High-performance reconnaissance framework

options:
  -h, --help            show this help message and exit
  -t TARGET, --target TARGET
                        Target domain, wildcard domain (*.example.com), or path to file with targets
  -mode {wild,wildcard,domain,specific,auto}
                        Scan mode: wild/wildcard (enumerate subdomains), domain/specific 
                        (test given domain directly, skip subdomains), auto (detect from input)
  -c CONFIG, --config CONFIG
                        Path to config file
  -v, --verbose         Verbose output
  -o OUTPUT, --output OUTPUT
                        Custom output directory name (default: scan_TIMESTAMP)
  --max-concurrent MAX_CONCURRENT
                        Maximum number of targets to process concurrently (default: 1)
  --js                  Enable advanced JavaScript analysis module (download &
                        scan JS files for secrets, endpoints, & DOM XSS)
```

### Practical Examples

**1. Standard Bug Bounty Workflow (Wildcard)**
Enumerate all subdomains, resolve them, crawl them, and scan them:
```bash
python main.py -t example.com --mode wild
# Or equivalently:
python main.py -t *.example.com --mode wild
```

**2. Targeted Application Scan (Specific Domain)**
Skip subdomain enumeration and focus all crawling and scanning power on a single app:
```bash
python main.py -t target.com --mode domain
```

**3. Large Scale Multi-Target (File Input)**
Scan a massive list of assets. Use `--mode auto` so the tool automatically determines if a line is a wildcard (`*.target.com`) or a specific host (`admin.target.com`).
```bash
python main.py -t bug_bounty_scope.txt --mode auto -o HackerOne_Scan
```

**4. Advanced JavaScript Analysis & Secrets Extraction**
Turn on the `--js` flag to activate the deeply integrated JavaScript analysis engine. Instead of just collecting `.js` URLs, this module actively downloads and parses every discovered JavaScript and TypeScript file in real-time to uncover high-impact vulnerabilities:

* **API Key & Secret Hunting**: Uses extensive, highly-tuned Regex patterns to identify and extract exposed credentials, including:
  * AWS Access Keys & Secrets
  * Google Cloud / Maps API Keys
  * Stripe Secret Keys
  * PayPal Secret Tokens
  * GitHub Personal Access Tokens
  * Slack Webhook Tokens & Bot Tokens
  * Weglot API Keys (`wg_...`)
  * JWT (JSON Web Tokens)
  * Mailgun API Keys
  * Generic keys (matches patterns for `api_key`, `secret_key`, `access_token`, `bearer_token`, etc.)
* **Hidden Endpoint Extraction**: Parses the JavaScript AST and regex to find hidden API routes, internal dev endpoints, and GraphQL paths that weren't discovered during crawling.
* **DOM XSS Sinks**: Identifies dangerous JavaScript sinks (like `innerHTML`, `document.write`, `eval()`) to flag potential DOM-based XSS vulnerabilities.

```bash
python main.py -t example.com --mode wild --js
```
---
## License
MIT License. See `LICENSE` for more information.
