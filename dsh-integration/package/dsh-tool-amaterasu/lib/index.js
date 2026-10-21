// Scope-gated amaterasu bug-bounty tools for the DeepSeek Harness (durable
// package). Mirrors the dynamic plugin `amtrs-1`: every tool shells out to
// `python3 -m amaterasu.agent.dsh_bridge --stdin-json` (the CLI facade), so the
// scope/RoE/fail-closed safety stays single-sourced in Python. The payload is
// passed on stdin, so no model/user string ever goes through shell quoting.
import { defineTool } from "@deepseek-ai/dsh-tools";

export const name = "amaterasu-tools";
export const inject = ["tools"];

function parentOf(p) {
  const i = String(p).lastIndexOf("/");
  return i <= 0 ? String(p) : String(p).slice(0, i);
}

export function apply(ctx) {
  const shell = ctx.get("shell");
  const sandboxPolicy = ctx.get("sandboxPolicy");
  if (shell === undefined || sandboxPolicy === undefined) return;

  const workspaceRoot = String(sandboxPolicy.workspaceRoot || "");
  const importRoot = parentOf(workspaceRoot);
  const bridge = "python3 -m amaterasu.agent.dsh_bridge --stdin-json";

  async function call(request, timeoutMs) {
    let spec;
    try {
      spec = shell.resolve({
        command: bridge,
        workdir: importRoot,
        timeoutMs: timeoutMs || 120000,
        stdoutMaxBytes: 400000,
        stdin: JSON.stringify(request),
      });
    } catch (e) {
      return { error: "shell.resolve failed: " + (e && e.message ? e.message : String(e)) };
    }
    let res;
    try {
      res = await shell.run(spec);
    } catch (e) {
      return { error: "shell.run failed: " + (e && e.message ? e.message : String(e)) };
    }
    const out = (res.stdout && res.stdout.text) || "";
    const err = (res.stderr && res.stderr.text) || "";
    if (out.trim()) {
      try {
        return JSON.parse(out.trim());
      } catch (e) {
        return { error: "unparseable bridge output", stdout: out.trim().slice(0, 4000), stderr: err.trim().slice(0, 2000), exitCode: res.exitCode };
      }
    }
    return { error: "bridge produced no stdout", stderr: err.trim().slice(0, 2000), exitCode: res.exitCode, timedOut: res.timedOut };
  }

  function tool(toolName, description, parameters, makeRequest, timeoutMs) {
    ctx.tools.register(defineTool({
      name: toolName,
      description,
      parameters,
      output: {
        schema: { type: "json" },
        render(_a, v) {
          return [{ type: "text", text: typeof v === "string" ? v : JSON.stringify(v) }];
        },
      },
      async execute(args) {
        const ms = typeof timeoutMs === "function" ? timeoutMs(args || {}) : timeoutMs;
        return await call(makeRequest(args || {}), ms);
      },
    }));
  }

  tool(
    "amaterasu_capabilities",
    "List every capability amaterasu can invoke: arsenal tools, hunt skills, personas, and the full pipeline — optionally filtered by kind (arsenal_tool|skill|persona|pipeline) and/or vuln_class. Read-only menu for discovering what to drive.",
    {
      kind: { type: "string", enum: ["arsenal_tool", "skill", "persona", "pipeline"] },
      vuln_class: { type: "string" },
    },
    (a) => ({ command: "list", kind: a.kind, vuln_class: a.vuln_class }),
    60000,
  );

  tool(
    "amaterasu_skill",
    "Load one amaterasu hunt skill body by name (e.g. sqli-hunting, idor-hunting, ssrf-hunting, auth-bypass). Retrieval-first knowledge for your reasoning — read-only, no traffic. Discover names via amaterasu_capabilities(kind=skill).",
    { name: { type: "string", required: true } },
    (a) => ({ command: "skill", name: a.name }),
    60000,
  );

  tool(
    "amaterasu_rag",
    "Query the amaterasu RAG knowledge base (bug-bounty writeups + CRITICAL/HIGH CVEs). Returns top hits with title, vuln_class, snippet, score. Use to ground payloads/techniques for a specific tech+vuln_class before probing.",
    {
      text: { type: "string", required: true },
      k: { type: "integer" },
      source: { type: "string" },
    },
    (a) => ({ command: "rag", text: a.text, k: a.k || 8, source: a.source }),
    180000,
  );

  tool(
    "amaterasu_arsenal",
    "Run ONE curated, scope-gated amaterasu arsenal tool (nuclei, dalfox, xsstrike, byp4xx, jwt_tool, interactsh-client, response-differ, sspp-probe, cspt-finder, ffuf, katana, arjun, linkfinder, sqlmap) against an in-scope target to confirm or expand a specific lead. scope[] is REQUIRED and fail-closed. Aggressive tools (sqlmap) require a justification and run enumeration-safe; destructive flags are refused. Returns a bounded summary (exit_code, ran, scope_ok, finding_count, top lines, truncated raw).",
    {
      tool: { type: "string", required: true },
      target: { type: "string", required: true },
      scope: { type: "array", items: { type: "string" }, required: true },
      args: { type: "array", items: { type: "string" } },
      justification: { type: "string" },
    },
    (a) => ({ command: "arsenal", tool: a.tool, target: a.target, scope: a.scope || [], args: a.args || [], justification: a.justification }),
    480000,
  );

  tool(
    "amaterasu_status",
    "Read the live status of an amaterasu hunt engagement. If apex is omitted, returns the most-recently-active apex with pending work. Returns phase, core_done, core_hosts, cap_gaps, internal_pending, unvalidated_candidates, confirmed count, and whether report.md exists. Read-only monitor for a pipeline run.",
    { apex: { type: "string" } },
    (a) => ({ command: "status", apex: a.apex }),
    60000,
  );

  tool(
    "amaterasu_report",
    "Read the generated amaterasu submission report (targets/<apex>/report.md) for an engagement. Returns the bounded report body.",
    { apex: { type: "string", required: true } },
    (a) => ({ command: "report", apex: a.apex }),
    60000,
  );

  tool(
    "amaterasu_cost",
    "Read the cost/tool/loop telemetry for an amaterasu engagement (cost by phase/host, tool frequency, loop incidents, top LLM calls) from targets/<apex>/events.jsonl. Read-only.",
    { apex: { type: "string", required: true } },
    (a) => ({ command: "cost", apex: a.apex }),
    60000,
  );

  tool(
    "amaterasu_directive",
    "Append a steering directive to targets/<apex>/directives.jsonl to promote a capped vuln class (seed_host + vuln_class) into the top-N hunt slice; the orchestrator drains it at the next phase boundary. Requires seed_host.",
    {
      apex: { type: "string", required: true },
      seed_host: { type: "string", required: true },
      vuln_class: { type: "string", required: true },
      hint: { type: "string" },
    },
    (a) => ({ command: "directive", apex: a.apex, seed_host: a.seed_host, vuln_class: a.vuln_class, hint: a.hint }),
    60000,
  );

  tool(
    "amaterasu_run",
    "Run the amaterasu hunt pipeline for one apex within a scope. This is the single full_hunt capability (recon→fingerprint→triage→battery→explore_bot→cve_analyst→hunt→auth_hunt→strix_exploit→validate→report); use phases to run a cheap subset (e.g. \"recon,fingerprint,triage\"). scope[] is REQUIRED and fail-closed. Everything-on: provider=hybrid (Ollama+DeepSeek), recon_strategist, crawl (deep endpoint harvest), payload_forge, auth_transport, burp, tier=all. Set background=true to launch detached and get a pid+log, then poll amaterasu_status and read amaterasu_report/cost. Set mock=true for an offline dry-run. Run ONE apex at a time.",
    {
      apex: { type: "string", required: true },
      scope: { type: "array", items: { type: "string" }, required: true },
      phases: { type: "string" },
      provider: { type: "string", enum: ["deepseek", "claude-code", "hybrid", "ollama"] },
      model: { type: "string" },
      egress: { type: "string", enum: ["proxy", "direct", "off"] },
      tier: { type: "string", enum: ["core", "internal", "all"] },
      max_hunts: { type: "integer" },
      mock: { type: "boolean" },
      recon_strategist: { type: "boolean" },
      payload_forge: { type: "string", enum: ["on", "off"] },
      crawl: { type: "boolean" },
      auth_transport: { type: "string", enum: ["browser", "raw"] },
      burp: { type: "string", enum: ["auto", "require", "off"] },
      compact_hunt: { type: "boolean" },
      background: { type: "boolean" },
      timeout_s: { type: "integer" },
    },
    (a) => ({
      command: "run", apex: a.apex, scope: a.scope || [],
      phases: a.phases, provider: a.provider, model: a.model, egress: a.egress,
      tier: a.tier, max_hunts: a.max_hunts,
      mock: !!a.mock, recon_strategist: !!a.recon_strategist,
      payload_forge: a.payload_forge, crawl: !!a.crawl,
      auth_transport: a.auth_transport, burp: a.burp, compact_hunt: !!a.compact_hunt,
      spawn: !!a.background, timeout_s: a.timeout_s || 900,
    }),
    (a) => (a && a.background ? 120000 : (((a && a.timeout_s) || 900) + 120) * 1000),
  );
}
