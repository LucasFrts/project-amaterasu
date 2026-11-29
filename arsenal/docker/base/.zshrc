# ─── Oh-My-ZSH ───────────────────────────────────────────────────────────────
export ZSH="$HOME/.oh-my-zsh"
ZSH_THEME="agnoster"

plugins=(
  git
  zsh-autosuggestions
  zsh-syntax-highlighting
)

source $ZSH/oh-my-zsh.sh

# ─── PATH ────────────────────────────────────────────────────────────────────
export GOROOT=/usr/local/go
export GOPATH=$HOME/go
export PATH=$GOPATH/bin:$GOROOT/bin:$PATH

# ─── History ─────────────────────────────────────────────────────────────────
HISTSIZE=50000
SAVEHIST=50000
HISTFILE=~/.zsh_history
setopt HIST_IGNORE_DUPS
setopt HIST_IGNORE_SPACE
setopt SHARE_HISTORY

# ─── Environment ─────────────────────────────────────────────────────────────
export WORDLISTS=/root/wordlists
export SECLISTS=$WORDLISTS/SecLists
export TOOLKIT=/root/toolkit

# ─── Bug Bounty Functions ─────────────────────────────────────────────────────

# Full recon pipeline for a domain
bb-recon() {
  local domain="${1:?Usage: bb-recon <domain> [output-dir]}"
  local outdir="${2:-recon-$domain}"
  mkdir -p "$outdir"
  echo "\n[*] [1/5] Subdomain enumeration..."
  subfinder -d "$domain" -silent | anew "$outdir/subdomains.txt"
  echo "[*] [2/5] DNS resolution..."
  cat "$outdir/subdomains.txt" | dnsx -a -silent | anew "$outdir/resolved.txt"
  echo "[*] [3/5] HTTP probe + fingerprint..."
  cat "$outdir/resolved.txt" | httpx -title -tech-detect -status-code \
      -o "$outdir/httpx-live.txt" -silent
  echo "[*] [4/5] JS crawl (katana)..."
  cat "$outdir/httpx-live.txt" | katana -jc -silent -o "$outdir/endpoints.txt" 2>/dev/null || true
  echo "[*] [5/5] Nuclei scan..."
  nuclei -l "$outdir/httpx-live.txt" -severity medium,high,critical \
      -silent -o "$outdir/nuclei-findings.txt" 2>/dev/null || true
  echo "\n[+] Done — results in: $outdir/"
  echo "    Live hosts : $(wc -l < "$outdir/httpx-live.txt" 2>/dev/null || echo 0)"
  echo "    Endpoints  : $(wc -l < "$outdir/endpoints.txt" 2>/dev/null || echo 0)"
  echo "    Findings   : $(wc -l < "$outdir/nuclei-findings.txt" 2>/dev/null || echo 0)"
}

# URL mining (gau + waybackurls from multiple sources)
bb-urls() {
  local domain="${1:?Usage: bb-urls <domain> [output-file]}"
  local outfile="${2:-all-urls-$domain.txt}"
  echo "[*] Mining URLs for $domain..."
  {
    gau "$domain" 2>/dev/null
    echo "$domain" | waybackurls 2>/dev/null
  } | anew "$outfile"
  echo "[+] Total URLs: $(wc -l < "$outfile")"
}

# Nuclei scan on live hosts file
bb-nuclei() {
  local input="${1:-httpx-live.txt}"
  shift 2>/dev/null || true
  nuclei -l "$input" -severity medium,high,critical "$@"
}

# XSS hunt: gf filter → dalfox
bb-xss() {
  local urls="${1:-all-urls.txt}"
  echo "[*] XSS hunt on $(wc -l < "$urls") URLs..."
  cat "$urls" | gf xss | dalfox pipe --silence | tee xss-findings.txt
}

# SQLi candidates via gf
bb-sqli() {
  local urls="${1:-all-urls.txt}"
  cat "$urls" | gf sqli | tee sqli-candidates.txt
  echo "[+] SQLi candidates: $(wc -l < sqli-candidates.txt)"
}

# SSRF candidates via gf
bb-ssrf() {
  local urls="${1:-all-urls.txt}"
  cat "$urls" | gf ssrf | tee ssrf-candidates.txt
  echo "[+] SSRF candidates: $(wc -l < ssrf-candidates.txt)"
}

# Open redirect candidates via gf
bb-redirect() {
  local urls="${1:-all-urls.txt}"
  cat "$urls" | gf redirect | tee redirect-candidates.txt
  echo "[+] Redirect candidates: $(wc -l < redirect-candidates.txt)"
}

# Subdomain takeover check (subjack + SubOver)
bb-takeover() {
  local subs="${1:-subdomains.txt}"
  echo "[*] Running subjack..."
  subjack -w "$subs" -t 100 -timeout 30 -ssl -v 2>/dev/null | tee takeover-subjack.txt
  echo "[*] Running SubOver..."
  SubOver -l "$subs" 2>/dev/null | tee takeover-subover.txt
}

# Port scan: naabu (fast) → nmap (deep on found ports)
bb-ports() {
  local host="${1:?Usage: bb-ports <host>}"
  echo "[*] naabu top-1000 scan..."
  naabu -host "$host" -top-ports 1000 -silent -o "ports-$host.txt"
  local ports
  ports=$(awk -F: '{print $2}' "ports-$host.txt" | tr '\n' ',' | sed 's/,$//')
  if [ -n "$ports" ]; then
    echo "[*] nmap service scan on ports: $ports"
    nmap -sV -sC -p "$ports" "$host" -oN "nmap-$host.txt"
  fi
}

# WAF detection before active scanning
bb-waf() {
  local target="${1:?Usage: bb-waf <url-or-domain>}"
  wafw00f "$target"
}

# S3 bucket enumeration for a keyword/company
bb-s3() {
  local keyword="${1:?Usage: bb-s3 <keyword>}"
  s3scanner scan --bucket "$keyword" 2>/dev/null || \
  s3scanner --bucket-file <(echo "$keyword") 2>/dev/null || \
  echo "Usage: s3scanner --help"
}

# Directory brute force with ffuf
bb-dir() {
  local url="${1:?Usage: bb-dir <url> [wordlist]}"
  local wl="${2:-$SECLISTS/Discovery/Web-Content/raft-medium-words.txt}"
  ffuf -u "${url}/FUZZ" -w "$wl" -mc 200,201,204,301,302,307,401,403 \
      -c -ac -o "ffuf-$(date +%s).json" -of json
}

# Interactsh — start OOB callback listener
bb-oob() {
  echo "[*] Starting interactsh-client (OOB listener)..."
  echo "[*] Use the generated URL in SSRF/blind injection payloads."
  interactsh-client
}

# ─── Browser AI (browser-use) ────────────────────────────────────────────────
# AI-driven browser with vision: the LLM sees the page and decides actions.
# Use for: login flows, OAuth, IDOR with 2 accounts, stored XSS validation,
# any exploratory navigation where selectors are unknown in advance.

bb-browse() {
  if [ -z "$1" ]; then
    echo "Usage: bb-browse \"<task in natural language>\""
    echo "Example: bb-browse \"Login at https://app.target.com as a@x.com / pass, then test IDOR by swapping user IDs in /api/users/{id}\""
    return 1
  fi
  if [ -z "$ANTHROPIC_API_KEY" ] && [ -z "$OPENAI_API_KEY" ] && [ -z "$GOOGLE_API_KEY" ]; then
    echo "[!] No LLM key. Export ANTHROPIC_API_KEY / OPENAI_API_KEY / GOOGLE_API_KEY first."
    return 1
  fi
  local task="$*"
  /opt/browser-use-venv/bin/python - <<PYEOF
import asyncio, os
from browser_use import Agent
from browser_use.llm import ChatAnthropic, ChatOpenAI, ChatGoogle

if os.getenv("ANTHROPIC_API_KEY"):
    llm = ChatAnthropic(model=os.getenv("BROWSER_USE_MODEL", "claude-sonnet-4-5"))
elif os.getenv("OPENAI_API_KEY"):
    llm = ChatOpenAI(model=os.getenv("BROWSER_USE_MODEL", "gpt-4o"))
else:
    llm = ChatGoogle(model=os.getenv("BROWSER_USE_MODEL", "gemini-2.0-flash"))

agent = Agent(task="""${task}""", llm=llm)
asyncio.run(agent.run())
PYEOF
}

# Run a Python file from /workspace/tooling/browser-use/examples/ (or any path)
bb-browse-flow() {
  local script="${1:?Usage: bb-browse-flow <path/to/flow.py>}"
  if [ -z "$ANTHROPIC_API_KEY" ] && [ -z "$OPENAI_API_KEY" ] && [ -z "$GOOGLE_API_KEY" ]; then
    echo "[!] No LLM key. Export ANTHROPIC_API_KEY / OPENAI_API_KEY / GOOGLE_API_KEY first."
    return 1
  fi
  /opt/browser-use-venv/bin/python "$script"
}

# Convenience: run a packaged example
bb-browse-example() {
  local name="${1:?Usage: bb-browse-example <idor|xss|oauth|js-mining>}"
  local base="/workspace/tooling/browser-use/examples"
  case "$name" in
    idor)      bb-browse-flow "$base/idor-second-account.py" ;;
    xss)       bb-browse-flow "$base/xss-stored-flow.py" ;;
    oauth)     bb-browse-flow "$base/oauth-redirect-test.py" ;;
    js-mining) bb-browse-flow "$base/js-mining-spa.py" ;;
    *) echo "Unknown example: $name (try: idor / xss / oauth / js-mining)" ;;
  esac
}

# ─── Aliases ─────────────────────────────────────────────────────────────────
alias ll='ls -lah --color=auto'
alias la='ls -la --color=auto'
alias grep='grep --color=auto'

# Navigation
alias workspace='cd /workspace'
alias toolkit='cd ~/toolkit'
alias wl='cd ~/wordlists'
alias sl='cd ~/wordlists/SecLists'

# Quick tool shortcuts
alias pdns='dnsx -a -resp'
alias alive='httpx -silent -status-code'
alias crawl='katana -jc -silent'
alias fuzz='ffuf -w $SECLISTS/Discovery/Web-Content/raft-medium-words.txt -mc 200,201,204,301,302,307,401,403'
alias dirf='gobuster dir -w $SECLISTS/Discovery/Web-Content/directory-list-2.3-medium.txt'
alias ports='naabu -top-ports 1000 -silent'
alias harvest='theharvester -b all'

# ─── Welcome banner ──────────────────────────────────────────────────────────
echo ""
echo "  \033[1;32m╔══════════════════════════════════════╗\033[0m"
echo "  \033[1;32m║      Bug Bounty Toolkit — Ready      ║\033[0m"
echo "  \033[1;32m╚══════════════════════════════════════╝\033[0m"
echo ""
echo "  \033[1;33mPipelines:\033[0m"
echo "    bb-recon <domain>      Full recon (subfinder→dnsx→httpx→katana→nuclei)"
echo "    bb-urls <domain>       URL mining (gau + waybackurls)"
echo "    bb-nuclei [file]       Nuclei medium/high/critical scan"
echo "    bb-xss [urls]          XSS hunt (gf → dalfox)"
echo "    bb-sqli [urls]         SQLi candidates (gf)"
echo "    bb-ssrf [urls]         SSRF candidates (gf)"
echo "    bb-redirect [urls]     Open redirect candidates (gf)"
echo "    bb-ports <host>        Port scan (naabu + nmap)"
echo "    bb-takeover [subs]     Subdomain takeover (subjack + SubOver)"
echo "    bb-waf <target>        WAF detection (wafw00f)"
echo "    bb-dir <url>           Directory brute force (ffuf)"
echo "    bb-oob                 OOB listener (interactsh-client)"
echo ""
echo "  \033[1;33mAI Browser (vision):\033[0m"
echo "    bb-browse \"<task>\"     AI navigates the page (needs LLM API key)"
echo "    bb-browse-flow <.py>   Run a custom browser-use Python flow"
echo "    bb-browse-example <n>  Pre-built: idor | xss | oauth | js-mining"
echo ""
echo "  \033[1;33mPaths:\033[0m"
echo "    /workspace             → your bug-bounty projects folder"
echo "    ~/wordlists/SecLists   → SecLists wordlists"
echo "    ~/toolkit              → cloned tools"
echo ""
