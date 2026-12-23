#!/usr/bin/env python3
"""
PreInvocation Tool-Router Hook

On the first invocation of each user turn, embeds the user's latest prompt and
injects the few MCP tools / skills whose cards best match it, with
copy-paste-ready call_mcp_tool JSON. Injects nothing when nothing matches.
Always fails open: any error results in an empty injection.

Disable with env K3_TOOL_ROUTER=off, or log-only with K3_TOOL_ROUTER=probe.
"""

import datetime
import hashlib
import io
import json
import os
import pickle
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MODE = os.environ.get("K3_TOOL_ROUTER", "active").lower()
EMBED_URL = os.environ.get("K3_EMBED_URL", "http://127.0.0.1:8082/v1/embeddings")
FLOOR = 0.76
SKILL_FLOOR = 0.78
MARGIN = 0.055
CUE_BOOST = 0.0
BM25_WEIGHT = 0.07
BM25_DENSE_GATE = 0.52
MAX_MCP = 3
MAX_PER_SERVER = 2
MAX_SKILLS = 2
MAX_CHARS = 1200
MIN_PROMPT = 12
PROMPT_CAP = 2000
EMBED_TIMEOUT = 1.5
TAIL_BYTES = 262_144
DIM = 768
MODEL = "embeddinggemma-2-270m"

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

try:
    from _hook_io import REPO_ROOT, append_jsonl_bounded, get_plugin_log_dir, log_hook_error, record_heartbeat
except Exception:  # broken (not just missing) _hook_io must not crash the hook
    REPO_ROOT = (Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).resolve() if os.environ.get("AGY_WORKSPACE_ROOT", "").strip() and Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).exists() else Path.cwd())
    def get_plugin_log_dir(repo_root: Path | None = None) -> Path:
        return (repo_root or REPO_ROOT) / ".agents" / "logs"
    def append_jsonl_bounded(path: Path | str, record: dict, max_lines: int = 1000, *, log_errors: bool = True) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, ensure_ascii=True) + "\n")
    def log_hook_error(hook_name: str, exc: Exception, context: str = "") -> None:
        pass
    def record_heartbeat(hook_name: str, event: str, **kwargs) -> dict:
        return {}

_DEFAULT_ROUTER_FILE = REPO_ROOT / "k3-mcp-toolbox-public" / "k3-mcp-toolbox" / "src" / "tool_router.pkl"
ROUTER_FILE = _DEFAULT_ROUTER_FILE
ROUTER_LOG_PROMPT_CAP = 500
MAX_ROUTER_LOG_LINES = 2000
LOG_FILE = REPO_ROOT / ".agents" / "logs" / "tool_router.jsonl"
EMPTY = {"injectSteps": []}
HEADER = "[K3 TOOL ROUTER] These K3 tools match this request. Call directly if useful (no schema lookup needed):"

_STOP_UNI = {
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "do", "does", "for", "from",
    "get", "give", "go", "has", "have", "he", "her", "here", "him", "his", "how", "i", "if",
    "in", "into", "is", "it", "its", "just", "let", "like", "make", "me", "my", "no", "not",
    "now", "of", "on", "one", "only", "or", "other", "our", "out", "over", "please", "put",
    "say", "see", "she", "should", "so", "some", "such", "take", "than", "that", "the",
    "their", "them", "then", "there", "these", "they", "this", "those", "to", "too",
    "up", "use", "using", "very", "want", "was", "we", "were", "what", "when", "where", "which",
    "while", "who", "why", "will", "with", "would", "you", "your", "mcp", "tool", "purpose",
    "server", "overview", "call", "guidance", "file", "code", "function", "method", "line", "diff", "change",
}
_STOP_BI = {
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "from", "in", "into", "is",
    "it", "its", "of", "on", "or", "so", "that", "the", "this", "to", "with", "mcp", "tool",
    "purpose", "server", "overview", "call", "guidance",
}
TOOL_PATTERNS = {
    "graphify.query_graph": re.compile(r"\b(query_graph|query graph|call graph|ast query|who calls|blast radius|demo.*graphify|graphify.*help)\b", re.I),
    "graphify.god_nodes": re.compile(r"\b(god nodes?|most connected|centrality)\b", re.I),
    "graphify.graph_stats": re.compile(r"\b(graph stats?|graph summary)\b", re.I),
    "graphify.triage_prs": re.compile(r"\b(triage prs?|triage pull requests?)\b", re.I),
    "graphify.get_pr_impact": re.compile(r"\b(pr impact|blast radius of (this|the) pr)\b", re.I),
    "graphify.list_prs": re.compile(r"\b(list prs?|list pull requests?)\b", re.I),
    "k3-agent-ops.ops_check_ports": re.compile(r"\b(check ports?|eaddrinuse|port conflict|free port|port \d+ (in use|busy|occupied|listening)|is port \d+ open)\b", re.I),
    "k3-agent-ops.ops_free_port": re.compile(r"\b(free port|kill port|release port)\b", re.I),
    "k3-agent-ops.ops_kill_zombies": re.compile(r"\b(kill zombies?|zombie process|kill stuck)\b", re.I),
    "k3-agent-ops.ops_system_health": re.compile(r"\b(system health|system status|cpu spike|ram leak)\b", re.I),
    "k3-doc-intel.doc_extract_text": re.compile(r"(\.pdf\b|\.docx\b|\b(extract text|parse pdf|read pdf|parse docx|extract docx|invoice|receipt|contract|scanned document)\b)", re.I),
    "k3-doc-intel.doc_search": re.compile(r"\b(doc search|search documents|search chunks)\b", re.I),
    "k3-local-llm.local_models_list": re.compile(r"\b(local models?|installed models?|gguf models?|downloaded models?|gemma 4|rtx 5080 models?)\b", re.I),
    "k3-local-llm.local_server_start": re.compile(r"\b(start local server|boot llama|run gemma|start llama-server|local_server_start|launch local llm)\b", re.I),
    "k3-local-llm.local_server_status": re.compile(r"\b(local server status|is llama-server running|port 8081|local llm status)\b", re.I),
    "k3-local-llm.local_complete": re.compile(r"\b(local_complete|local completion|offline completion|ask local model|run on 5080|local inference)\b", re.I),
    "k3-local-llm.local_embed": re.compile(r"\b(local_embed|offline embedding|local embedding|embeddinggemma)\b", re.I),
    "k3-local-llm.local_model_download": re.compile(r"\b(download gguf|download local model|local_model_download|pull gemma)\b", re.I),
    "home_mcp.list_home_resources": re.compile(r"\b(google home devices?|smart home devices?|list home resources?)\b", re.I),
    "home_mcp.run_home_actions": re.compile(r"\b(turn (on|off) the .* lights?|dim the .* lights?|set the thermostat|lock the front door|home mcp)\b", re.I),
    "k3-mrl-memory.mrl_search": re.compile(r"\b(mrl search|search memory|search past decisions?|past context|prior decisions?|prior sessions?|previous .* decisions?|previous sessions?)\b", re.I),
    "k3-mrl-memory.mrl_search_skills": re.compile(r"\b(mrl_search_skills|search archived skills?|find a skill for)\b", re.I),
    "k3-mrl-memory.mrl_search_books": re.compile(r"\b(mrl_search_books|search (the )?books? index|static archive corpus)\b", re.I),
    "k3-worktree-ops.worktree_create": re.compile(r"\b(create worktree|new worktree|git worktree)\b", re.I),
    "perplexity-ask.perplexity_ask": re.compile(r"\b(perplexity|search the web for current|latest news)\b", re.I),
    "github-mcp-server.create_pull_request": re.compile(r"\b(create pr|open pr|create pull request|open pull request)\b", re.I),
    "github-mcp-server.list_pull_requests": re.compile(r"\b(list prs?|list pull requests?)\b", re.I),
}

_URL_RE = re.compile(r"https?://\S+", re.I)

SKILL_PATTERNS = {
    "git-pushing": re.compile(r"\b(git push|pushing commits|push to remote|remote tracking branch|stage and commit)\b", re.I),
    "find-bugs": re.compile(r"^\s*DEEP BUG HUNT:|\b(adversarial security audit|vulnerability scan|attack vector review|bug audit on newly added database code)\b", re.I),
    "plan-writing": re.compile(r"\b(build the plan|implementation plan|plan for hand off)\b", re.I),
    "deep-research": re.compile(r"\b(deep research|comprehensive research|market research|literature review|research jobs)\b", re.I),
    "search-specialist": re.compile(r"\b(search-specialist|advanced search operators?)\b", re.I),
    "copywriting": re.compile(r"\b(copywriting|marketing copy|landing page headline)\b", re.I),
    "mcp-builder": re.compile(r"\b(mcp-builder|create mcp server)\b", re.I),
    "multi-agent-patterns": re.compile(r"\b(multi-agent-patterns|agent topology)\b", re.I),
    "writing-skills": re.compile(r"\b(writing-skills|skill authoring|create a skill|new skill)\b", re.I),
    "postgresql": re.compile(r"\b(postgres(?:ql)?|rls|row[- ]level security|gin index|brin|pg_stat|timestamptz)\b", re.I),
    "fastapi-pro": re.compile(r"\b(fastapi|pydantic v2|uvicorn|async sqlalchemy|starlette)\b", re.I),
    "nextjs-best-practices": re.compile(r"\b(next\.?js|app router|server actions?|next-intl|rsc|isr)\b", re.I),
    "react-best-practices": re.compile(r"\b(react 19|useeffect|usememo|hydration|re-?renders?|bundle barrel)\b", re.I),
    "typescript-pro": re.compile(r"\b(typescript|tsconfig|branded types?|mapped types?|infer |variance)\b", re.I),
    "firebase": re.compile(r"\b(firebase|firestore|app hosting|security rules|firebase auth)\b", re.I),
    "gcp-cloud-run": re.compile(r"\b(cloud run|gcloud run|artifact registry|pub/sub trigger|cloud run functions?)\b", re.I),
    "adk-python": re.compile(r"\b(google\.adk|adk 2\.0|llmagent|mcptoolset|toolcontext|sequentialagent)\b", re.I),
    "frontend-design": re.compile(r"\b(landing page|ui design|design system|typography|hero section|css tokens?)\b", re.I),
    "powershell-windows": re.compile(r"\b(powershell|pwsh|erroractionpreference|convertto-json|\.ps1)\b", re.I),
    "deslop": re.compile(r"\b(deslop|ai slop|strip boilerplate|narrating comments)\b", re.I),
    "create-pr": re.compile(r"\b(create a pr|open a pr|pull request description|gh pr create)\b", re.I),
    "codebase-design": re.compile(r"\b(deep module|ousterhout|feathers seam|shallow wrapper|interface design)\b", re.I),
    "dispatching-parallel-agents": re.compile(r"\b(parallel agents?|fan out|concurrent subagents?|unrelated failures)\b", re.I),
}
_BM25_CACHE: dict[tuple[int, str, int], tuple[list[list[str]], dict[str, int], float]] = {}


def _strip_urls(text: str) -> str:
    return re.sub(r"\s+", " ", _URL_RE.sub(" ", text)).strip()


def _has_explicit_slash(prompt_no_urls: str, name: str) -> bool:
    low = name.lower()
    if re.search(rf"(?:^|\s)/{re.escape(low)}(?:\s|$|[.,!?;:])", prompt_no_urls):
        return True
    return low == "plan-writing" and bool(
        re.search(r"(?:^|\s)/plan(?:\s|$|[.,!?;:])", prompt_no_urls)
    )


def _stem(w: str) -> str:
    if len(w) > 5 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 5 and w.endswith("ing"):
        w = w[:-3]
    elif len(w) > 4 and w.endswith("ed"):
        w = w[:-2]
    elif len(w) > 4 and w.endswith("es"):
        w = w[:-2]
    elif len(w) > 3 and w.endswith("s") and not w.endswith("ss"):
        w = w[:-1]
    if len(w) > 4 and w.endswith("e"):
        w = w[:-1]
    if len(w) > 4 and w[-1] == w[-2]:
        w = w[:-1]
    return w


def _tokenize(text: str) -> tuple[list[str], list[str]]:
    raw = re.findall(r"[a-z0-9]+", text.lower())
    uni = [_stem(w) for w in raw if w not in _STOP_UNI and len(w) > 1]
    bi_words = [_stem(w) for w in raw if w not in _STOP_BI and len(w) > 1]
    bi = [f"{bi_words[i]}_{bi_words[i + 1]}" for i in range(len(bi_words) - 1)]
    return uni, bi


def _get_bm25_index(keys: list[str], meta: dict) -> tuple[list[list[str]], dict[str, int], float]:
    try:
        mtime_ns = ROUTER_FILE.stat().st_mtime_ns
    except OSError:
        mtime_ns = 0
    cache_key = (len(meta), str(ROUTER_FILE), mtime_ns)
    if cache_key in _BM25_CACHE:
        return _BM25_CACHE[cache_key]
    doc_all: list[list[str]] = []
    df: dict[str, int] = {}
    for k in keys:
        m = meta[k]
        name_tok = m.get("name", "").replace(".", " ").replace("-", " ").replace("_", " ")
        t = f"{name_tok} {m.get('purpose', '')} {m.get('text', '')}"
        u, b = _tokenize(t)
        comb = u + b
        doc_all.append(comb)
        for w in set(comb):
            df[w] = df.get(w, 0) + 1
    avgdl = sum(len(d) for d in doc_all) / max(1, len(doc_all))
    _BM25_CACHE[cache_key] = (doc_all, df, avgdl)
    return doc_all, df, avgdl


def clean_prompt(text: str) -> str:
    """Extract the user's words, dropping harness-added tagged blocks."""
    cleaned = re.sub(r"<(CONTEXT_SUMMARY|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>.*?</\1>", " ", text, flags=re.S)
    m = re.search(r"<USER_REQUEST>(.*)</USER_REQUEST>", cleaned, re.S)
    if m:
        if not cleaned[:m.start()].strip() and not cleaned[m.end():].strip():
            text = m.group(1)
        else:
            text = re.sub(r"</?USER_REQUEST>", " ", cleaned)
    else:
        text = cleaned
    text = re.sub(r"<([A-Z_]+)>.*?</\1>", " ", text, flags=re.S)
    text = re.sub(r"<[A-Z_]+>.*", " ", text, flags=re.S)
    return re.sub(r"\s+", " ", text).strip()


def last_user_input(transcript_path: str, max_bytes: int = TAIL_BYTES) -> tuple[str | None, str]:
    """Return (prompt, status). status: ok | stale | missing | none | subagent_no_prompt."""
    p = Path(transcript_path) if transcript_path else None
    if p is None or not p.is_file():
        return None, "missing"
    with p.open("rb") as f:
        f.seek(max(0, p.stat().st_size - max_bytes))
        lines = f.read().decode("utf-8", "replace").splitlines()

    parsed_steps = []
    has_user_input = False
    for line in lines:
        try:
            step = json.loads(line)
            if isinstance(step, dict):
                parsed_steps.append(step)
                if step.get("type") == "USER_INPUT":
                    has_user_input = True
        except json.JSONDecodeError:
            continue

    if not parsed_steps:
        return None, "none"

    if not has_user_input:
        return None, "subagent_no_prompt"

    for step in reversed(parsed_steps):
        kind = step.get("type")
        if kind == "PLANNER_RESPONSE":
            return None, "stale"
        if kind == "USER_INPUT":
            text = clean_prompt(str(step.get("content", "")))
            return (text or None), ("ok" if text else "none")
    return None, "none"


def get_api_key(workspaces: list[str]) -> str | None:
    key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if key:
        return key.strip()
    for root in [*map(Path, workspaces), REPO_ROOT]:
        env = root / ".env.local"
        if env.is_file():
            for raw in env.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                line = raw.strip()
                if line.startswith(("GEMINI_API_KEY=", "GOOGLE_API_KEY=")):
                    val = line.split("=", 1)[1].strip().strip("'\"")
                    if val:
                        return val
    return None


def _is_loopback_embed_url(url: str = EMBED_URL) -> bool:
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    return host in {"127.0.0.1", "localhost", "::1"}


def embed(text: str, api_key: str = "", timeout: float = EMBED_TIMEOUT):
    import numpy as np

    if _is_loopback_embed_url(EMBED_URL):
        timeouts = [1.5, 2.0] if timeout == EMBED_TIMEOUT else [timeout]
        body = json.dumps({"model": MODEL, "input": f"task: search result | query: {text}"}).encode("utf-8")
        last_exc: Exception | None = None
        values = None
        for idx, t in enumerate(timeouts):
            req = urllib.request.Request(
                EMBED_URL,
                data=body,
                headers={"Content-Type": "application/json", "Connection": "close"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=t) as resp:
                    values = json.loads(resp.read().decode("utf-8"))["data"][0]["embedding"]
                break
            except (urllib.error.URLError, TimeoutError, ConnectionResetError, OSError) as exc:
                last_exc = exc
                if idx + 1 < len(timeouts):
                    time.sleep(0.15)
        if values is None:
            assert last_exc is not None
            raise last_exc
    else:
        timeouts = [2.5, 3.0] if timeout == EMBED_TIMEOUT else [timeout]
        body = json.dumps({"model": MODEL, "content": {"parts": [{"text": text}]}}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["x-goog-api-key"] = api_key
        last_exc: Exception | None = None
        values = None
        for t in timeouts:
            req = urllib.request.Request(EMBED_URL, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=t) as resp:
                    values = json.loads(resp.read().decode("utf-8"))["embedding"]["values"]
                break
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_exc = exc
        if values is None:
            assert last_exc is not None
            raise last_exc
    vec = np.asarray(values[:DIM], dtype=np.float32)
    norm = float(np.linalg.norm(vec))
    return vec / norm if norm > 0 else vec


def _compute_bm25_scores(prompt: str, keys: list[str], meta: dict) -> list[float]:
    import math
    from collections import Counter

    doc_all, df, avgdl = _get_bm25_index(keys, meta)
    n_docs = len(doc_all)
    qu, qb = _tokenize(prompt)
    q_toks = qu + qb
    if not q_toks or not n_docs:
        return [0.0] * len(keys)

    idf = {w: math.log((n_docs - df[w] + 0.5) / (df[w] + 0.5) + 1.0) for w in set(q_toks) if w in df}
    if not idf:
        return [0.0] * len(keys)

    k1 = 1.5
    b = 0.75
    raw_scores: list[float] = []
    for doc in doc_all:
        dl = len(doc)
        tf = Counter(doc)
        s = 0.0
        for w in q_toks:
            if w in tf and w in idf:
                f = tf[w]
                s += idf[w] * (f * (k1 + 1.0)) / (f + k1 * (1.0 - b + b * dl / max(1.0, avgdl)))
        raw_scores.append(s / (s + 6.0) if s > 0 else 0.0)
    return raw_scores


def score_cards(prompt: str, q_vec, keys: list[str], meta: dict, matrix, cue_boost: float = CUE_BOOST):
    """Router v4 calibrated score: dense cosine + Okapi BM25 lexical boost + targeted intent gating."""
    import numpy as np

    scores = (matrix @ q_vec).astype(np.float32).copy()
    p_clean = prompt.strip()
    p_low = p_clean.lower()
    p_no_url = _strip_urls(p_low)
    if cue_boost > 0:
        for i, k in enumerate(keys):
            cue = meta[k].get("cue")
            if cue and re.search(cue, p_no_url):
                scores[i] += cue_boost

    n_cards = len(keys)
    if n_cards < 20:
        return scores

    is_subagent = bool(re.search(r"^\s*(You are (the )?|Your identity:|You are a )\w+", prompt, re.I))
    bm25_scores = _compute_bm25_scores(p_no_url, keys, meta)

    # 1. Fast-path: Direct word-boundary slash invocations get direct boost (ignoring URLs)
    for i, k in enumerate(keys):
        if _has_explicit_slash(p_no_url, meta[k]["name"]):
            scores[i] = max(scores[i], 0.95)

    # 2. BM25 lexical signal (gated on minimum dense similarity) + targeted intent patterns
    for i, k in enumerate(keys):
        m = meta[k]
        name = m["name"]
        kind = m["kind"]
        sc = float(scores[i])
        bm = bm25_scores[i]

        if not is_subagent and sc >= BM25_DENSE_GATE and bm > 0:
            scores[i] += BM25_WEIGHT * bm

        if kind == "mcp":
            pat = TOOL_PATTERNS.get(name)
            has_pat = bool(pat and pat.search(p_no_url))
            if not is_subagent and name.startswith("graphify.") and "graphify" in p_no_url:
                has_pat = True

            min_thr = 0.45 if (has_pat and re.search(r"(\.pdf\b|\.docx\b|invoice|scanned document)", p_no_url)) else 0.52
            if has_pat and sc >= min_thr:
                scores[i] += 0.18
        elif kind == "skill":
            pat = SKILL_PATTERNS.get(name)
            has_pat = bool(pat and pat.search(p_no_url))
            min_thr = 0.50 if (has_pat and "research jobs" in p_no_url) else 0.54
            if is_subagent:
                if has_pat and sc >= 0.56:
                    scores[i] += 0.18
                else:
                    scores[i] *= 0.85
            else:
                if has_pat and sc >= min_thr:
                    scores[i] += 0.18

    return scores


def score_cards_lexical_only(prompt: str, keys: list[str], meta: dict):
    """Deterministic fallback scoring when loopback embedding is unavailable."""
    import numpy as np

    scores = np.zeros(len(keys), dtype=np.float32)
    p_no_url = _strip_urls(prompt.strip().lower())
    if not p_no_url or not keys:
        return scores

    is_subagent = bool(re.search(r"^\s*(You are (the )?|Your identity:|You are a )\w+", prompt, re.I))
    bm25_scores = _compute_bm25_scores(p_no_url, keys, meta)

    for i, k in enumerate(keys):
        m = meta[k]
        name = m["name"]
        kind = m["kind"]
        if _has_explicit_slash(p_no_url, name):
            scores[i] = 0.95
            continue
        if is_subagent:
            continue
        if kind == "mcp":
            pat = TOOL_PATTERNS.get(name)
            if (pat and pat.search(p_no_url)) or (name.startswith("graphify.") and "graphify" in p_no_url):
                scores[i] = 0.82
        elif kind == "skill":
            pat = SKILL_PATTERNS.get(name)
            if pat and pat.search(p_no_url):
                scores[i] = 0.82
        if len(keys) >= 20 and bm25_scores[i] >= 0.65:
            scores[i] = max(float(scores[i]), 0.79)
    return scores


def select(keys: list[str], meta: dict, scores, floor: float = FLOOR, margin: float = MARGIN,
           max_mcp: int = MAX_MCP, max_skills: int = MAX_SKILLS, skill_floor: float = SKILL_FLOOR,
           per_server: int = MAX_PER_SERVER) -> dict[str, list[tuple[str, float]]]:
    """Pick top matches per kind: above that kind's floor, within margin of its best, capped per MCP server."""
    picks: dict[str, list[tuple[str, float]]] = {"mcp": [], "skill": []}
    tops: dict[str, float] = {}
    per: dict[str, int] = {}
    seen: set[str] = set()
    floors = {"mcp": floor, "skill": skill_floor}
    for i in sorted(range(len(keys)), key=lambda j: -float(scores[j])):
        s = float(scores[i])
        if s < min(floors.values()):
            break
        m = meta[keys[i]]
        kind = m["kind"]
        if s < floors.get(kind, floor) or m["name"] in seen:
            continue
        tops.setdefault(kind, s)
        if s < tops[kind] - margin:
            continue
        if kind == "mcp":
            if len(picks["mcp"]) >= max_mcp or per.get(m["server"], 0) >= per_server:
                continue
            per[m["server"]] = per.get(m["server"], 0) + 1
        elif len(picks.get(kind, [])) >= max_skills:
            continue
        picks.setdefault(kind, []).append((keys[i], s))
        seen.add(m["name"])
    return picks


def render(picks: dict, meta: dict, max_chars: int = MAX_CHARS) -> str:
    lines = [HEADER]
    for k, s in picks.get("mcp", []):
        m = meta[k]
        purpose = m.get("purpose", "")[:80]
        lines.append(f"- {m['name']} ({s:.2f}) {purpose}: {m['call']}")
    skills = [
        f"{meta[k]['name']}{' [archived]' if meta[k].get('archived') else ''} ({s:.2f}) -> read_file {meta[k]['call']}"
        for k, s in picks.get("skill", [])
    ]
    if skills:
        lines.append("Skills: " + "; ".join(skills))
    while len("\n".join(lines)) > max_chars and len(lines) > 2:
        lines.pop()
    text = "\n".join(lines)
    return text[: max_chars - 1] + "…" if len(text) > max_chars else text


def _get_log_path() -> Path:
    override = os.environ.get("K3_ROUTER_LOG_PATH")
    return Path(override) if override else (get_plugin_log_dir() / "tool_router.jsonl")


def _log(record: dict) -> None:
    try:
        append_jsonl_bounded(_get_log_path(), record, max_lines=MAX_ROUTER_LOG_LINES)
    except Exception as exc:
        log_hook_error("tool_router", exc, "write_router_log")


def run(payload: dict) -> dict:
    if MODE == "off" or payload.get("invocationNum", 0) != 0:
        return EMPTY
    t0 = time.perf_counter()
    record = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "mode": MODE,
        "conv": payload.get("conversationId", ""),
        "root_conv": payload.get("rootConversationId", ""),
    }

    def done(status: str, result: dict = EMPTY, **extra) -> dict:
        record.update(status=status, latency_ms=int((time.perf_counter() - t0) * 1000), **extra)
        _log(record)
        return result

    raw_lu = str(payload.get("lastUserInput") or "")
    prompt: str | None = clean_prompt(raw_lu) if raw_lu.strip() else None
    pstatus = "last_user_input" if prompt else "none"
    if not prompt and record["root_conv"] and record["conv"] and record["root_conv"] != record["conv"]:
        return done("no_prompt:subagent_skip")
    if not prompt:
        tpath = payload.get("transcriptPath", "")
        prompt, pstatus = last_user_input(tpath)
        if prompt is None and pstatus in ("stale", "none"):
            time.sleep(0.075)
            p2, s2 = last_user_input(tpath)
            if p2 is not None:
                prompt, pstatus = p2, s2
    if prompt is None:
        return done(f"no_prompt:{pstatus}")
    try:
        from secret_gate import find_secret as _find_secret, redact_secrets_in_text as _redact_secrets
    except Exception as exc:
        log_hook_error("tool_router", exc, "secret_gate_import")
        return done("secret_gate_unavailable")
    if _find_secret(prompt) is not None:
        record["prompt"] = "[REDACTED:SECRET_BLOCKED]"
        return done("secret_blocked")
    safe_prompt, _ = _redact_secrets(prompt[:ROUTER_LOG_PROMPT_CAP], respect_allowlist=False)
    record.update(prompt=safe_prompt, prompt_len=len(prompt), prompt_sha1=hashlib.sha1(prompt.encode("utf-8")).hexdigest()[:12])
    if len(prompt) < MIN_PROMPT:
        return done("short_prompt")
    if not ROUTER_FILE.is_file():
        return done("no_router_file")
    api_key = ""
    if not _is_loopback_embed_url(EMBED_URL):
        workspaces = list(payload.get("workspacePaths") or ([payload["cwd"]] if payload.get("cwd") else []))
        api_key = get_api_key(workspaces) or ""
        if not api_key:
            return done("no_api_key")
    try:
        if ROUTER_FILE == _DEFAULT_ROUTER_FILE and not ROUTER_FILE.resolve().is_relative_to(REPO_ROOT.resolve()):
            raise ValueError(f"ROUTER_FILE escapes REPO_ROOT: {ROUTER_FILE}")
        raw_pkl = ROUTER_FILE.read_bytes()
        sha_sidecar = ROUTER_FILE.with_name(f"{ROUTER_FILE.name}.sha256")
        if sha_sidecar.is_file():
            expected_sha = sha_sidecar.read_text(encoding="utf-8").strip().split()[0].lower()
            actual_sha = hashlib.sha256(raw_pkl).hexdigest().lower()
            if expected_sha and actual_sha != expected_sha:
                raise ValueError(f"tool_router.pkl SHA-256 mismatch: {actual_sha[:12]} != {expected_sha[:12]}")
        router = pickle.loads(raw_pkl)
    except Exception as exc:
        log_hook_error("tool_router", exc, "load_router")
        return done(f"error:{type(exc).__name__}")
    degraded = False
    try:
        q = embed(prompt[:PROMPT_CAP], api_key)
        scores = score_cards(prompt, q, router["keys"], router["meta"], router["matrix"])
    except Exception as exc:
        if _is_loopback_embed_url(EMBED_URL):
            degraded = True
            scores = score_cards_lexical_only(prompt, router["keys"], router["meta"])
        else:
            log_hook_error("tool_router", exc, "embed_router")
            return done(f"error:{type(exc).__name__}")
    picks = select(router["keys"], router["meta"], scores)
    suggested = [[k, round(s, 3)] for kind in ("mcp", "skill") for k, s in picks.get(kind, [])]
    if not suggested:
        best = float(scores.max()) if len(scores) else 0.0
        status = "degraded:bm25_below_threshold" if degraded else "below_threshold"
        return done(status, best=round(best, 3))
    if MODE == "probe":
        return done("degraded:bm25_probe" if degraded else "probe", suggested=suggested)
    status = "degraded:bm25_only" if degraded else "injected"
    return done(status, {"injectSteps": [{"systemMessage": {"systemMessage": render(picks, router["meta"])}}]}, suggested=suggested)


def main() -> None:
    if hasattr(sys.stdin, "buffer"):
        sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="replace")
    if hasattr(sys.stdout, "buffer"):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    record_heartbeat("tool_router", "PreInvocation")
    try:
        raw = sys.stdin.read().lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not raw:
            print(json.dumps(EMPTY))
            return
        payload = json.loads(raw)
        result = run(payload) if isinstance(payload, dict) else EMPTY
    except Exception as exc:
        log_hook_error("tool_router", exc, "main")
        result = EMPTY
    print(json.dumps(result))


if __name__ == "__main__":
    main()
