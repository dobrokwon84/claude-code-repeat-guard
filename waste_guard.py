"""waste_guard: 클로드 코드가 같은 실패를 되풀이할 때 4번째 시도를 막는 PreToolUse 훅.

하는 일 두 가지(모델 호출 없음, 파이썬 표준 라이브러리만):
1. 반복 시도 차단: 같은 대상(셸은 프로그램과 하위 명령, 브라우저는 조작 종류, 그 밖은 파일·주소)이 연달아 2번 실패하면
   3번째에 경고하고, 3번 실패하면 4번째를 막는다. 같은 호출이 같은 결과를 낸 경우도 같은 셈이다.
   파일 수정이나 상태를 바꾸는 명령이 성공하면, 또는 그 대상이 한 번 성공하면 셈을 지운다.
   네트워크 일시 오류와 다른 훅이 거부한 호출은 세지 않는다.
2. 큰 문서 통째 읽기 차단: .md·.txt 같은 문서를 한 번에 20KB 넘게 읽으면(Read, cat·type·Get-Content) 막고
   검색 후 필요한 범위만 읽으라고 안내한다.

결과는 대화 기록 파일(transcript_path) 끝부분에서 읽는다. 훅이 고장 나면 그냥 통과시킨다(fail-open).

설치: 이 파일을 ~/.claude/hooks/waste_guard.py에 두고 settings.example.json의 내용을 ~/.claude/settings.json에 넣는다.
내 기록으로 재 보기: python waste_guard.py measure ~/.claude/projects
기준 바꿔 보기: 환경 변수 WASTE_GUARD_BLOCK_AT=2 (기본 3, 경고는 그보다 1 적을 때)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sys
from pathlib import Path

BLOCK_AT = int(os.environ.get("WASTE_GUARD_BLOCK_AT") or 3)  # 앞선 실패가 이만큼이면 이번 호출을 막는다
WARN_AT = BLOCK_AT - 1  # 이만큼이면 경고만
WINDOW = 12  # 최근 도구 호출 이만큼 안에서만 센다
TAIL_BYTES = 768 * 1024
DOC_MAX = 20_000
DOC_EXT = {".md", ".markdown", ".txt", ".rst", ".adoc"}
READ_DEFAULT_LINES = 2000  # Read 도구가 limit 없이 읽는 줄 수

# 보고·대기·알림 도구는 같은 호출을 여러 번 해도 정상이라 세지 않는다.
EXEMPT = {"ToolSearch", "ReadNotifications", "SendMessage", "TaskGet", "TaskOutput", "TaskList", "TaskStop", "TaskCreate",
          "TaskUpdate", "TodoWrite", "Monitor", "AskUserQuestion", "ExitPlanMode", "Skill", "ScheduleWakeup",
          "PushNotification", "SubagentHandback"}
# 내 환경의 보고·알림용 MCP 도구가 있으면 이름 앞부분을 쉼표로 적는다. 예: WASTE_GUARD_EXEMPT=mcp__slack__,mcp__notify__
EXEMPT_PREFIX = tuple(p for p in (os.environ.get("WASTE_GUARD_EXEMPT") or "").split(",") if p)
EDIT_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SHELL = {"Bash", "PowerShell"}
BROWSER = re.compile(r"^mcp__(claude-in-chrome__|remote-devices__Claude_Browser__|remote-devices__computer_|computer-use__|"
                     r"Claude_Browser__|Claude_in_Chrome__)")

FAIL_HEAD = re.compile(r"^(Exit code [1-9]\d*|<tool_use_error>)|Traceback \(most recent call last\)|^FAILED\b|^ERROR:|"
                       r"\bFAILED \((failures|errors)=", re.M)
BROWSER_FAIL = re.compile(r"(?i)\[BLOCKED|timed? ?out|시간 초과|^\s*error\b|not found|no such|failed to|cannot |unable to")
GUARD_DENY = re.compile(r"(?i)\bhook\b[^\n]{0,60}\b(denied|blocked|error)\b|denied this tool|"
                        r"^\s*(<tool_use_error>\s*)?(Error:\s*)?\[(?!Errno|WinError|BLOCKED)[^\]\n]{1,30}\]", re.M)
TRANSIENT = re.compile(r"(?i)could not resolve host|connection (reset|refused|timed out)|operation timed out|"
                       r"temporary failure|network is unreachable|\b(429|502|503|504)\b|rate limit|RPC failed|early EOF|"
                       r"remote end hung up|TLS handshake|SSL_ERROR|unexpected disconnect")

READ_ONLY = {"ls", "dir", "cat", "type", "head", "tail", "grep", "rg", "egrep", "find", "wc", "echo", "pwd", "sed", "awk",
             "less", "more", "file", "stat", "du", "df", "which", "where", "tree", "diff", "sha256sum", "md5sum", "date",
             "sleep", "test", "true", "get-content", "gc", "select-string", "get-childitem", "gci", "test-path",
             "get-item", "measure-object", "write-output", "write-host", "jq", "env", "printenv", "basename", "dirname"}
GIT_READ = {"status", "log", "diff", "show", "rev-parse", "branch", "remote", "ls-files", "blame", "describe", "fetch"}
DUMP = {"cat", "type", "get-content", "gc", "more", "less", "bat", "nl", "tac"}
DUMP_LIMIT_FLAG = re.compile(r"(?i)^-(totalcount|head|tail|first|last)$")
FILTER = re.compile(r"(?i)^(head|tail|grep|rg|egrep|sed|awk|wc|select-string|select-object|sls|findstr|sort|uniq|cut|"
                    r"sha\d*sum|md5sum|measure-object|python3?|py|jq|tr|tee|out-null|base64)$")
SEG_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\n)\s*")
ENV_SET = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

RETRY_HOW = ("원인을 한 줄로 적고 방법을 바꿔라(다른 도구, 다른 명령, 원인을 고친 뒤 다시). 파일 수정이나 상태를 바꾸는 명령이 "
             "성공하거나 이 대상이 한 번 성공하면 다시 열린다.")


# ── 기록 파일 읽기 ─────────────────────────────────────────────────────────────

def _text(body) -> str:
    if isinstance(body, list):
        return " ".join(str(x.get("text") or "") if isinstance(x, dict) and x.get("type") != "image"
                        else (str(x.get("source", {}).get("data", "")) if isinstance(x, dict) else str(x))
                        for x in body)
    return str(body or "")


def _digest(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "ignore")).hexdigest()


def parse(lines) -> list[dict]:
    """도구 호출 목록(차례대로): name·input·id·done·failed·denied·rhash·msg. 결과가 아직 없으면 done=False."""
    calls: list[dict] = []
    by_id: dict[str, dict] = {}
    for line in lines:
        try:
            j = json.loads(line)
        except (ValueError, TypeError):
            continue
        m = j.get("message") if isinstance(j, dict) else None
        content = m.get("content") if isinstance(m, dict) else None
        if not isinstance(content, list):
            continue
        for c in content:
            if not isinstance(c, dict):
                continue
            if c.get("type") == "tool_use" and c.get("id") not in by_id:
                e = {"id": c.get("id"), "name": c.get("name") or "", "input": c.get("input") or {}, "done": False,
                     "failed": False, "denied": False, "rhash": "", "msg": m.get("id")}
                by_id[e["id"]] = e
                calls.append(e)
            elif c.get("type") == "tool_result" and c.get("tool_use_id") in by_id:
                e = by_id[c["tool_use_id"]]
                body = c.get("content")
                head = _text(body)[:600]
                e["done"], e["rhash"] = True, _digest(_text(body))
                e["denied"] = bool(GUARD_DENY.search(head))
                e["failed"] = bool(c.get("is_error")) or bool(FAIL_HEAD.search(head)) or (
                    bool(BROWSER.match(e["name"])) and bool(BROWSER_FAIL.search(head[:300])))
                e["transient"] = e["failed"] and bool(TRANSIENT.search(head))
    return calls


def tail_calls(path: Path | None) -> list[dict]:
    if not path or not path.is_file():
        return []
    with path.open("rb") as f:
        size = f.seek(0, 2)
        f.seek(max(0, size - TAIL_BYTES))
        data = f.read().decode("utf-8", "ignore")
    lines = data.split("\n")
    if size > TAIL_BYTES:
        lines = lines[1:]  # 잘린 첫 줄
    return parse(lines)


def transcript_of(d: dict) -> Path | None:
    tp = d.get("transcript_path")
    if not d.get("agent_id"):
        return Path(tp) if tp else None
    if d.get("agent_transcript_path"):
        return Path(d["agent_transcript_path"])
    if not tp:
        return None
    p = Path(tp)
    if p.name.startswith("agent-"):
        return p
    return p.parent / (d.get("session_id") or p.stem) / "subagents" / f"agent-{d['agent_id']}.jsonl"


# ── 반복 시도 ─────────────────────────────────────────────────────────────────

def exempt(name: str) -> bool:
    return name in EXEMPT or bool(EXEMPT_PREFIX) and name.startswith(EXEMPT_PREFIX)


def _words(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd, posix=False)
    except ValueError:
        return cmd.split()


def _strip(w: str) -> str:
    return w.strip("\"'")


def _prog(w: str) -> str:
    return re.split(r"[\\/]", _strip(w))[-1].lower()


HD_OPEN = re.compile(r"<<-?\s*(['\"]?)(\w+)\1")
PS_HERE = re.compile(r"@(['\"])[ \t]*\r?\n.*?\r?\n\1@", re.S)


def split_heredoc(cmd: str) -> tuple[str, str]:
    """(heredoc·here-string 본문을 뺀 명령, 뺀 본문)."""
    bodies: list[str] = []

    def keep(m: re.Match) -> str:
        bodies.append(m.group(0))
        return "Q"

    cmd = PS_HERE.sub(keep, cmd)
    lines, out, i = cmd.split("\n"), [], 0
    while i < len(lines):
        out.append(lines[i])
        m = HD_OPEN.search(lines[i])
        i += 1
        if m:
            while i < len(lines) and lines[i].strip() != m.group(2):
                bodies.append(lines[i])
                i += 1
            i += 1
    return "\n".join(out), "\n".join(bodies)


def shell_key(cmd: str) -> str:
    """셸 명령의 대상: 실행 단위마다 프로그램 + 첫 두 비옵션 낱말(cd·환경 변수 앞붙이 제외). heredoc 본문은 지문으로 붙인다."""
    head, body = split_heredoc(cmd.strip())
    parts = []
    for seg in SEG_SPLIT.split(head):
        if not seg.strip() or re.match(r"(?i)^\s*(cd|set-location|pushd)\b", seg):
            continue
        words = [w for w in _words(seg.split("|")[0]) if not ENV_SET.match(w) and w != "&"]
        prog = _prog(words[0]) if words else ""
        if not prog:
            continue
        parts.append(" ".join([prog, *[_strip(w) for w in words[1:] if not w.startswith("-")][:2]]))
    key = " && ".join(parts)[:200] or " ".join(head.split())[:80]
    if body:
        key += " <<" + _digest(body)[:8]
    return key


def browser_kind(name: str, inp: dict) -> str:
    action = str(inp.get("action") or "")
    short = name.rsplit("__", 1)[-1]
    if "screenshot" in (action + short) or action == "zoom" or short == "computer_zoom":
        return "screenshot"
    if "javascript" in short:
        return "javascript"
    if "upload" in short:
        return "upload"
    if short in ("form_input", "computer_type", "computer_key") or action in ("type", "key"):
        return "input"
    if "click" in (action + short):
        return "click"
    if short == "navigate":
        return "navigate:" + str(inp.get("url") or "").split("?")[0][:120]
    return short + (":" + action if action else "")


def target_key(name: str, inp: dict) -> str:
    if name in SHELL:
        return name + "|" + shell_key(str(inp.get("command") or ""))
    if BROWSER.match(name):
        fam = name.split("__")[1] if "__" in name else name
        return "browser:" + fam + "|" + browser_kind(name, inp)
    for k in ("file_path", "notebook_path", "path", "url", "pattern", "query", "name", "id"):
        if inp.get(k):
            return name + "|" + str(inp[k])[:200]
    return name


def same_key(name: str, inp: dict) -> str:
    return name + "|" + json.dumps(inp, sort_keys=True, ensure_ascii=False, default=str)[:4000]


def changes_state(e: dict) -> bool:
    """성공했을 때 '고치는 일'로 보는 호출: 파일 수정 도구, 읽기 전용이 아닌 셸 명령."""
    if e["name"] in EDIT_TOOLS:
        return True
    if e["name"] not in SHELL:
        return False
    for seg in SEG_SPLIT.split(str(e["input"].get("command") or "")):
        words = [w for w in _words(seg.split("|")[0]) if not ENV_SET.match(w)]
        if not words:
            continue
        prog = _prog(words[0])
        if prog in ("cd", "set-location", "pushd"):
            continue
        if prog == "git":
            sub = next((_strip(w) for w in words[1:] if not w.startswith("-")), "")
            if sub in GIT_READ:
                continue
            return True
        if prog not in READ_ONLY:
            return True
    return False


def repeat_check(calls: list[dict], name: str, inp: dict, cur_id: str | None = None) -> tuple[str, str]:
    """(level, 사유). level: ok | warn | block."""
    if exempt(name):
        return "ok", ""
    tk, sk = target_key(name, inp), same_key(name, inp)
    seen = 0
    fails = 0
    same: list[str] = []
    for e in reversed(calls):
        if not e["done"] or e["id"] == cur_id or exempt(e["name"]) or e["denied"]:
            continue
        seen += 1
        if seen > WINDOW:
            break
        ek = target_key(e["name"], e["input"])
        if not e["failed"] and changes_state(e) and ek != tk:
            break  # 고치는 일이 성공했다: 그 앞의 시도는 세지 않는다
        if ek == tk:
            if not e["failed"]:
                if same_key(e["name"], e["input"]) == sk:
                    same.append(e["rhash"])
                    continue  # 같은 호출의 성공은 '같은 결과' 셈으로 넘긴다
                break  # 같은 대상이 다른 방법으로 성공했다
            if e.get("transient") and name in SHELL:
                continue
            fails += 1
            if same_key(e["name"], e["input"]) == sk:
                same.append(e["rhash"])
    n_same = sum(1 for h in same if h == same[0]) if same else 0
    if fails >= BLOCK_AT:
        return "block", f"같은 대상({tk[:120]})이 고치는 일 없이 {fails}번 연달아 실패했다"
    if n_same >= BLOCK_AT:
        return "block", f"같은 호출이 같은 결과를 {n_same}번 냈다(새 정보 없음, {tk[:120]})"
    if fails >= WARN_AT:
        return "warn", f"같은 대상({tk[:120]})이 {fails}번 연달아 실패했다"
    if n_same >= WARN_AT:
        return "warn", f"같은 호출이 같은 결과를 {n_same}번 냈다({tk[:120]})"
    return "ok", ""


# ── 큰 문서 통째 읽기 ──────────────────────────────────────────────────────────

def is_doc(p: Path) -> bool:
    return p.suffix.lower() in DOC_EXT


def range_bytes(p: Path, offset, limit) -> int:
    """Read 도구가 이 범위로 읽을 바이트 수(줄 단위). offset은 1부터."""
    try:
        start = max(0, int(offset or 1) - 1)
        count = int(limit) if limit else READ_DEFAULT_LINES
    except (TypeError, ValueError):
        start, count = 0, READ_DEFAULT_LINES
    if start == 0 and p.stat().st_size <= DOC_MAX:
        return p.stat().st_size
    total = 0
    with p.open("rb") as f:
        for i, line in enumerate(f):
            if i >= start + count:
                break
            if i >= start:
                total += len(line)
    return total


def _resolve(a: str, cwd: str | None) -> Path:
    a = os.path.expanduser(_strip(a))
    return Path(a) if os.path.isabs(a) or re.match(r"^[A-Za-z]:[\\/]", a) else Path(cwd or ".") / a


def shell_dumps(cmd: str, cwd: str | None) -> list[Path]:
    """걸러 보지 않고 통째로 출력하는 문서 파일(cat·type·Get-Content, 파이프 끝이 거르기·저장이 아님)."""
    out: list[Path] = []
    for seg in SEG_SPLIT.split(cmd):
        if not seg.strip() or re.search(r"(?<![0-9&])>(?!&)|Out-File|Set-Content", seg):
            continue  # 파일로 보내면 맥락에 안 들어온다
        stages = seg.split("|")
        first = [w for w in _words(stages[0]) if not ENV_SET.match(w)]
        if not first or _prog(first[0]) not in DUMP:
            continue
        if any(DUMP_LIMIT_FLAG.match(w) for w in first):
            continue
        later = [_words(s)[:1] for s in stages[1:]]
        if any(w and FILTER.match(_prog(w[0])) for w in later):
            continue
        for a in (w for w in first[1:] if not w.startswith("-")):
            p = _resolve(a, cwd)
            if is_doc(p) and p.is_file():
                out.append(p)
    return out


def read_check(name: str, inp: dict, cwd: str | None) -> tuple[str, str]:
    big: list[str] = []
    try:
        if name == "Read":
            p = Path(str(inp.get("file_path") or ""))
            if is_doc(p) and p.is_file():
                n = range_bytes(p, inp.get("offset"), inp.get("limit"))
                if n > DOC_MAX:
                    big.append(f"{p.name} {n // 1000}KB")
        elif name in SHELL:
            for p in shell_dumps(str(inp.get("command") or ""), cwd):
                s = p.stat().st_size
                if s > DOC_MAX:
                    big.append(f"{p.name} {s // 1000}KB")
    except OSError:
        return "ok", ""
    return ("block", ", ".join(big)) if big else ("ok", "")


# ── 훅 ───────────────────────────────────────────────────────────────────────

def _out(decision: str | None, text: str) -> dict:
    h: dict = {"hookEventName": "PreToolUse"}
    if decision == "deny":
        h.update(permissionDecision="deny", permissionDecisionReason=text)
    else:
        h["additionalContext"] = text
    return {"hookSpecificOutput": h}


def check(d: dict, calls: list[dict] | None = None) -> tuple[str, dict | None]:
    """PreToolUse 판정 (level, 훅 출력). level: ok | warn | retry_block | read_block."""
    name, inp = d.get("tool_name") or "", d.get("tool_input") or {}
    lv, why = read_check(name, inp, d.get("cwd"))
    if lv == "block":
        return "read_block", _out("deny", (
            f"[큰 문서 통째 읽기 차단] {why}를 한 번에 읽으려 했다({DOC_MAX // 1000}KB 초과). 대화에 남아 이후 응답마다 다시 읽힌다. "
            "Grep으로 필요한 절의 줄을 찾고 그 범위만 읽어라(Read offset/limit, sed -n 'a,bp'). "
            f"전부 필요하면 {DOC_MAX // 1000}KB 이하로 나눠 읽는다."))
    if calls is None:
        calls = tail_calls(transcript_of(d))
    lv, why = repeat_check(calls, name, inp, d.get("tool_use_id"))
    if lv == "block":
        return "retry_block", _out("deny", f"[반복 시도 차단] {why}. {BLOCK_AT + 1}번째 같은 시도는 막는다. " + RETRY_HOW)
    if lv == "warn":
        return "warn", _out(None, f"[반복 시도 경고] {why}. 이번이 {WARN_AT + 1}번째다. 또 안 되면 다음 시도는 막힌다. " + RETRY_HOW)
    return "ok", None


# ── 실측: 지난 기록에 같은 판정을 돌려 본다 ─────────────────────────────────────

def measure(paths: list[str], samples: int = 20) -> dict:
    files: list[Path] = []
    for a in paths:
        p = Path(os.path.expanduser(a))
        files += sorted(p.rglob("*.jsonl")) if p.is_dir() else [p]
    res = {"block_at": BLOCK_AT, "files": 0, "calls": 0, "warn": 0, "retry_block": 0, "block_ok": 0, "block_fail": 0,
           "read_block": 0, "sessions_blocked": 0, "block_samples": []}
    for f in files:
        try:
            calls = parse(f.read_text("utf-8", "ignore").split("\n"))
        except OSError:
            continue
        res["files"] += 1
        blocked_here = False
        for i, e in enumerate(calls):
            res["calls"] += 1
            prior = [c for c in calls[:i] if c["msg"] != e["msg"]]  # 한 응답에 함께 낸 호출은 앞선 실패로 세지 않는다
            lv, why = repeat_check(prior, e["name"], e["input"])
            if lv == "warn":
                res["warn"] += 1
            elif lv == "block":
                res["retry_block"] += 1
                res["block_ok" if e["done"] and not e["failed"] else "block_fail"] += 1  # block_ok = 막힌 시도가 실제로는 성공
                blocked_here = True
                if len(res["block_samples"]) < samples:
                    res["block_samples"].append({"file": f.name[:12], "i": i, "tool": e["name"][-40:], "why": why[:160]})
            if e["name"] == "Read" or e["name"] in SHELL:
                try:
                    if read_check(e["name"], e["input"], None)[0] == "block":
                        res["read_block"] += 1
                except OSError:
                    pass
        res["sessions_blocked"] += int(blocked_here)
    return res


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["measure"]:
        print(json.dumps(measure(argv[1:]), ensure_ascii=False, indent=1))
        return 0
    try:
        d = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
        if d.get("hook_event_name") != "PreToolUse":
            return 0
        _, out = check(d)
        if out:
            sys.stdout.buffer.write(json.dumps(out, ensure_ascii=False).encode("utf-8"))
    except Exception:  # noqa: BLE001  고장 나면 통과
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
