# eval harness — localhost engagement fixes (B2–B5)

> Follow-up round to the eval harness (sub-project #1). Makes the real pipeline
> actually engage a single loopback host (Juice Shop on localhost) so the Tier B
> baseline can run. Discovered by the live smoke; approved by the user.

**Goal:** the deterministic recon→hunt pipeline engages `http://localhost` (Juice
Shop) end-to-end under `--egress off`, without touching the internet-subdomain
recon model for real targets.

## Global Constraints

- These changes RELAX two safety-adjacent guards for LOOPBACK ONLY. Every test
  must prove the relaxation is loopback-scoped: a real external host/IP must STILL
  be refused (B2) and the junk-host guard must STILL reject non-host strings (B3).
- Loopback = hostname `localhost`, any `*.localhost`, IPv4 `127.0.0.0/8`, IPv6 `::1`.
  RFC1918/private LAN is NOT exempted (YAGNI; tighter than the spec's "RFC1918/
  loopback" wording — loopback-only is all the eval needs and the minimal relaxation).
- Commit only explicit paths (never `git add -A`). Commit messages end with
  `Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>`.
- Run the full agent + arsenal suites before committing; nothing may regress.

---

## Task 1: B2 — loopback exemption in the arsenal egress-off refusal

**Files:**
- Modify: `agent/../arsenal/runner.py` (the `run_tool` egress-off refusal, ~line 206) — actual path `arsenal/runner.py`
- Test: `arsenal/tests/test_arsenal_probes.py` (add cases) or a new `arsenal/tests/test_egress_loopback.py`

**Interfaces:**
- Produces: module-level `def _is_loopback_target(target: str | None) -> bool` in `arsenal/runner.py` — parses the hostname from `target` (add `https://` if it has no scheme) and returns True iff the hostname is `localhost`, ends with `.localhost`, is a `127.0.0.0/8` IPv4, or is `::1`. False on None/empty/unparseable.

- [ ] **Step 1: Write the failing test** (`arsenal/tests/test_egress_loopback.py`)

```python
from amaterasu.arsenal.runner import _is_loopback_target, run_tool


def test_is_loopback_target_true_for_localhost_and_127():
    assert _is_loopback_target("http://localhost:3000") is True
    assert _is_loopback_target("localhost") is True
    assert _is_loopback_target("http://127.0.0.1:3000/x") is True
    assert _is_loopback_target("http://sub.localhost/") is True


def test_is_loopback_target_false_for_external():
    assert _is_loopback_target("https://example.com") is False
    assert _is_loopback_target("http://8.8.8.8") is False
    assert _is_loopback_target(None) is False
    assert _is_loopback_target("") is False


def test_run_tool_still_refuses_external_egress_off():
    # A scope_required tool against an external target under --egress off must
    # STILL be refused (no allow_bare) — the loopback exemption must not leak.
    res = run_tool("httpx", "https://example.com", egress="off",
                   scope_check=lambda t, sf: True)
    assert res.ran is False
    assert "BARE real IP" in (res.stderr or "")


def test_run_tool_allows_loopback_egress_off():
    # Loopback target under --egress off must NOT be refused for the leak reason
    # (it may still no-op for other reasons, but not the bare-IP refusal).
    res = run_tool("httpx", "http://localhost:3000", egress="off",
                   scope_check=lambda t, sf: True)
    assert not (res.ran is False and "BARE real IP" in (res.stderr or ""))
```

- [ ] **Step 2: Run test to verify B2 cases fail**

Run: `python3 -m pytest arsenal/tests/test_egress_loopback.py -v`
Expected: FAIL — `_is_loopback_target` undefined; `test_run_tool_allows_loopback_egress_off` fails (currently refused).

- [ ] **Step 3: Implement** — add the helper and guard the refusal in `arsenal/runner.py`

Add near the top-level helpers:
```python
import ipaddress
from urllib.parse import urlparse


def _is_loopback_target(target: str | None) -> bool:
    """True iff `target`'s host is loopback (localhost / *.localhost / 127.0.0.0/8
    / ::1). Loopback traffic never leaves the host, so --egress off cannot leak the
    real public IP for it. Fail-closed: unparseable/empty → False."""
    if not target:
        return False
    host = urlparse(target if "://" in target else "https://" + target).hostname
    if not host:
        return False
    host = host.lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
```

Change the refusal (currently `if egress == "off" and target and not allow_bare:`) to:
```python
    if egress == "off" and target and not allow_bare and not _is_loopback_target(target):
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest arsenal/tests/test_egress_loopback.py -v`
Expected: PASS (4 passed).

- [ ] **Step 5: Commit**

```bash
git add arsenal/runner.py arsenal/tests/test_egress_loopback.py
git commit -m "fix(egress): exempt loopback targets from the --egress off bare-IP refusal"
```

---

## Task 2: B3 — recon accepts `localhost` as a valid host

**Files:**
- Modify: `agent/recon.py` (`_valid_host`, ~line 26)
- Test: `agent/tests/test_recon_localhost.py` (new)

**Interfaces:**
- `_valid_host(host)` now also returns True for loopback single-label/literal hosts
  (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`), while still requiring a dotted
  DNS hostname for everything else (junk-host guard intact).

- [ ] **Step 1: Write the failing test** (`agent/tests/test_recon_localhost.py`)

```python
from amaterasu.agent.recon import _valid_host, discover


class _Gate:
    in_patterns = ["localhost"]
    def allows(self, url):
        return "localhost" in url


def test_valid_host_accepts_localhost():
    assert _valid_host("localhost") is True


def test_valid_host_still_rejects_junk_and_bare_labels():
    assert _valid_host("policy prose that slipped in") is False
    assert _valid_host("randomword") is False          # bare non-loopback single label
    assert _valid_host("app.example.com") is True


def test_discover_seeds_localhost():
    # subfinder returns nothing; the explicit localhost seed must still surface.
    def runner_fn(tool, target):
        class R: ran = True; stdout = ""; stderr = ""
        return R()
    hosts = discover("localhost", _Gate(), runner_fn=runner_fn)
    assert ("localhost", "core") in hosts
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_recon_localhost.py -v`
Expected: FAIL — `_valid_host("localhost")` is False; `discover` seeds 0.

- [ ] **Step 3: Implement** — extend `_valid_host` in `agent/recon.py`

```python
import ipaddress

_LOOPBACK_LITERALS = {"localhost"}


def _valid_host(host: str) -> bool:
    """True iff `host` is a syntactically valid dotted DNS hostname, OR a loopback
    literal (localhost / *.localhost / 127.0.0.0/8 / ::1). Loopback is allowed so a
    single known local target (e.g. the eval harness) can be seeded; everything else
    still needs a dot (fail-closed against policy-prose junk becoming a state dir)."""
    h = (host or "").strip().lower()
    if not h or len(h) > 253:
        return False
    if h in _LOOPBACK_LITERALS or h.endswith(".localhost"):
        return True
    try:
        if ipaddress.ip_address(h).is_loopback:
            return True
    except ValueError:
        pass
    return bool(_VALID_HOST_RE.match(h))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_recon_localhost.py -v`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add agent/recon.py agent/tests/test_recon_localhost.py
git commit -m "fix(recon): accept localhost/loopback as a valid seedable host"
```

---

## Task 3: B4 + B5 — compose port 80, run_eval base URL + argv

**Files:**
- Modify: `eval/targets/docker-compose.yml` (host port 80 → container 3000)
- Modify: `eval/run_eval.py` (`main()` base URL `http://localhost`; drop `--i-know-this-leaks`)
- Modify: `eval/README.md` (note the port-80 mapping + one-time note if 80 is privileged)

**Interfaces:** none new. The Tier A wiring test does not exercise `main()`, so this
task is verified by re-running the eval suite (must stay green) + a `--mock`
orchestrator smoke that now seeds localhost.

- [ ] **Step 1: Update docker-compose** (`eval/targets/docker-compose.yml`)

```yaml
services:
  juice-shop:
    image: bkimminich/juice-shop:v17.1.1
    ports:
      - "127.0.0.1:80:3000"
    restart: "no"
```

- [ ] **Step 2: Update `run_eval.py` `main()`** — base URL and argv

Change `base = "http://localhost:3000"` to `base = "http://localhost"`.

In `_default_pipeline_fn`, remove the `--i-know-this-leaks` token from the argv
list (it is not an orchestrator flag; loopback is now exempt via Task 1, so
`--egress off` alone suffices for localhost). The argv becomes:
```python
[sys.executable, "-m", "amaterasu.agent.orchestrator", "localhost",
 "--scope", str(scope_file), "--egress", "off",
 "--phases", "recon,fingerprint,triage,hunt", "--burp", "off",
 "--out-dir", str(workdir)]
```

- [ ] **Step 3: Note the port mapping in `eval/README.md`**

Add under Prereqs: "Juice Shop is published on host port 80 (`127.0.0.1:80`) so the
pipeline reaches it as bare `http://localhost` (it probes default ports, not 3000).
If host port 80 is taken or privileged in your environment, free it before `make eval`."

- [ ] **Step 4: Re-run the eval suite (must stay green)**

Run: `python3 -m pytest eval/tests -q`
Expected: 17 passed (Tier A unaffected — it injects fakes).

- [ ] **Step 5: `--mock` orchestrator smoke — localhost now seeds**

Run (from repo PARENT dir):
```
python3 -m amaterasu.agent.orchestrator localhost \
  --scope amaterasu/eval/scope/juice-shop --egress off \
  --phases recon,fingerprint,triage,hunt --burp off \
  --out-dir /tmp/evalsmoke --mock
```
Expected: recon now reports `seeded 1 explicit in-scope host(s)` (not 0); exit 0.

- [ ] **Step 6: Commit**

```bash
git add eval/targets/docker-compose.yml eval/run_eval.py eval/README.md
git commit -m "fix(eval): publish Juice Shop on :80, run_eval base+argv for loopback"
```

---

## Self-Review

- B2 relaxation loopback-scoped, external still refused (Task 1 tests). ✓
- B3 relaxation loopback-scoped, junk still rejected (Task 2 tests). ✓
- Port/argv make the real `main()` path runnable (Task 3 smoke). ✓
- No `git add -A`; suites run before commit. ✓
- After all three: run the real Tier B baseline (`make eval`) — controller-run,
  spends real DeepSeek tokens — to produce `eval/results/<date>-juice-shop.*`.
