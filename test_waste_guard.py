"""waste_guard 단독 시험: python -m unittest test_waste_guard (이 폴더에서)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import waste_guard as wg  # noqa: E402

HERE = Path(__file__).resolve().parent


def lines(*steps):
    """steps: (도구 이름, 입력, 실패 여부). 한 응답에 호출 하나씩."""
    out = []
    for i, (name, inp, failed) in enumerate(steps):
        out.append(json.dumps({"message": {"id": f"m{i}", "content": [
            {"type": "tool_use", "id": f"t{i}", "name": name, "input": inp}]}}))
        out.append(json.dumps({"message": {"id": f"r{i}", "content": [
            {"type": "tool_result", "tool_use_id": f"t{i}", "is_error": failed,
             "content": "Exit code 1\nboom" if failed else "ok"}]}}))
    return out


PIP = ("Bash", {"command": "pip install torch"}, True)


class Repeat(unittest.TestCase):
    def test_third_try_warns_fourth_blocks(self):
        self.assertEqual(wg.repeat_check(wg.parse(lines(PIP)), *PIP[:2])[0], "ok")
        self.assertEqual(wg.repeat_check(wg.parse(lines(PIP, PIP)), *PIP[:2])[0], "warn")
        self.assertEqual(wg.repeat_check(wg.parse(lines(PIP, PIP, PIP)), *PIP[:2])[0], "block")

    def test_fix_clears_count(self):
        fix = ("Edit", {"file_path": "/x/requirements.txt"}, False)
        self.assertEqual(wg.repeat_check(wg.parse(lines(PIP, PIP, PIP, fix)), *PIP[:2])[0], "ok")

    def test_other_target_not_counted(self):
        other = ("Bash", {"command": "npm install"}, True)
        self.assertEqual(wg.repeat_check(wg.parse(lines(PIP, PIP, other)), *other[:2])[0], "ok")

    def test_hook_output_is_deny_json(self):
        with tempfile.TemporaryDirectory() as t:
            tp = Path(t) / "s.jsonl"
            tp.write_text("\n".join(lines(PIP, PIP, PIP)), "utf-8")
            d = {"hook_event_name": "PreToolUse", "transcript_path": str(tp), "tool_name": "Bash",
                 "tool_input": PIP[1], "tool_use_id": "now"}
            r = subprocess.run([sys.executable, str(HERE / "waste_guard.py")], input=json.dumps(d).encode(),
                               capture_output=True, check=True)
            out = json.loads(r.stdout.decode("utf-8"))["hookSpecificOutput"]
            self.assertEqual(out["permissionDecision"], "deny")
            self.assertIn("반복 시도 차단", out["permissionDecisionReason"])


class BigDoc(unittest.TestCase):
    def test_whole_read_blocked_range_ok(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "rules.md"
            p.write_text("가나다라마바사\n" * 2000, "utf-8")  # 약 44KB
            self.assertEqual(wg.read_check("Read", {"file_path": str(p)}, None)[0], "block")
            self.assertEqual(wg.read_check("Read", {"file_path": str(p), "offset": 1, "limit": 100}, None)[0], "ok")
            self.assertEqual(wg.read_check("Bash", {"command": f"cat {p}"}, None)[0], "block")
            self.assertEqual(wg.read_check("Bash", {"command": f"cat {p} | grep 가"}, None)[0], "ok")


class Threshold(unittest.TestCase):
    def test_env_block_at_2(self):
        env = {**os.environ, "WASTE_GUARD_BLOCK_AT": "2"}
        code = ("import waste_guard as w, json;"
                f"print(w.repeat_check(w.parse(json.loads({json.dumps(lines(PIP, PIP))!r})),'Bash', {{'command': 'pip install torch'}})[0])")
        r = subprocess.run([sys.executable, "-c", code], cwd=HERE, env=env, capture_output=True, text=True, check=True)
        self.assertEqual(r.stdout.strip(), "block")


if __name__ == "__main__":
    unittest.main()
