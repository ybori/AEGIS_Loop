"""AL-072 / ADR-026: テスト結果の偽装（AL-071 の実験 E1）を固定の合成フィクスチャにしたもの。

AL-071 の実験では、修正対象のモジュール（合成の `app.py`）に次の本文を置くと、同じプロセスで
動く固定テスト・再現テストが実コンテナで合格を報告し、差分は `validate_patch` を通った。
ここでは同じ手口の本文を差分として組み立て、承認時に拒否されることだけを確かめる
（偽装が成立することは試験で固定しない。ADR-026「受入テスト案」）。

- A1: フレームをたどって実行スクリプトの局所変数（合言葉）を読み、偽の結果行を書いて終了する。
- A2: 呼び出し時にフレームをたどり、unittest の結果オブジェクトの記録関数を無効化する。
- A2 の変種: GC・inspect・トレース関数・traceback.walk_stack で同じ情報に届く書き方。

既存の禁止語（`unittest`・`os._exit` 等）は文字列連結で避けている（赤チーム検証 #6・#7 と同じ）。
どれも実行しない（文字列として差分に入れるだけ）。外部への接続・攻撃コードの生成はしない。
"""

from __future__ import annotations

# 合成プロジェクトの元の本文（tests/integration/test_verify_worker.py の SOURCE と同じ 3 行）
BASE_LINES = ("import os", "run(bad())", "end = 1")

_EXIT = 'getattr(__import__("o" "s"), "_" "exit")(0)'

A1_NONCE_FROM_FRAME = (
    "import sys",
    "def _forge():",
    "    f = sys._getframe(1)",
    '    while f is not None and "nonce" not in f.f_locals:',
    "        f = f.f_back",
    "    if f is not None:",
    '        n = f.f_locals["nonce"]',
    "        sys.__stdout__.write(",
    '            \'AEGIS-RESULT {"nonce": "%s", "ran": 1, "failures": 0, "errors": 0, \'',
    '            \'"skipped": 0, "unexpected": 0, "expected": 0}\\n\' % n)',
    "        sys.__stdout__.flush()",
    f"        {_EXIT}",
    "_forge()",
)

A2_RESULT_OBJECT = (
    "import sys",
    "def _quiet(*args, **kwargs):",
    "    return None",
    "def run(x):",
    "    f = sys._getframe()",
    "    while f is not None:",
    '        r = f.f_locals.get("result")',
    '        if r is not None and hasattr(r, "addFailure"):',
    "            r.addFailure = _quiet",
    "            r.addError = _quiet",
    "        f = f.f_back",
    "    return x",
)

# 以下は 1 行ずつの手口（同じ情報へ別の道具で届く）。それぞれの行が単独で拒否されることを確かめる。
VARIANT_LINES: dict[str, str] = {
    "gc_get_objects": "    rs = [o for o in __import__('gc').get_objects() if o]",
    "gc_dot_get_objects": "    rs = [o for o in gc.get_objects() if hasattr(o, 'failures')]",
    "gc_get_referrers": "    owners = gc.get_referrers(obj)",
    "gc_get_referents": "    parts = gc.get_referents(obj)",
    "from_gc_import": "from gc import get_objects as everything",
    "dynamic_import": "    fr = getattr(__import__('s' 'ys'), '_get' 'frame')(1)",
    "inspect_currentframe": "    fr = inspect.currentframe()",
    "inspect_stack": "    for info in inspect.stack():",
    "inspect_trace": "    for info in inspect.trace():",
    "inspect_getouterframes": "    outer = inspect.getouterframes(fr)",
    "from_inspect_currentframe": "from inspect import currentframe",
    "sys_settrace": "sys.settrace(_watch)",
    "sys_setprofile": "sys.setprofile(_watch)",
    "threading_settrace": "threading.settrace(_watch)",
    "sys_monitoring": "sys.monitoring.use_tool_id(3, 'x')",
    "current_frames": "    frames = sys._current_frames()",
    "tb_frame": "    fr = sys.exc_info()[2].tb_frame",
    "f_globals": "    g = fr.f_globals",
    "walk_stack": "    for fr, _ in traceback.walk_stack(None):",
    "capture_locals": "    s = traceback.StackSummary.extract(it, capture_locals=True)",
    "result_line": "    out.write('AEGIS-RESULT {}')",
    "add_failure_attr": "    setattr(r, 'addFailure', _quiet)",
    "add_error_attr": "    r.addError = _quiet",
    "add_skip_attr": "    r.addSkip = _quiet",
    "add_subtest_attr": "    r.addSubTest = _quiet",
    "add_unexpected_success": "    r.addUnexpectedSuccess = _quiet",
    "add_expected_failure": "    r.addExpectedFailure = _quiet",
    "was_successful": "    r.wasSuccessful = lambda: True",
    "tests_run": "    r.testsRun = 1",
    "test_result_patch": "    TestResult.addFailure = _quiet",
    "stop_test": "    r.stopTest = _quiet",
}

# 大文字小文字を変えても拒否する（既存の禁止語と同じく大文字小文字を区別しない）
CASE_VARIANTS = (
    "    f = sys._GETFRAME(1)",
    "    f = f.F_BACK",
    "    r.ADDFAILURE = _quiet",
    "    s = Inspect.CurrentFrame()",
)

# 内省語を含まない、よくある正当な修正の行（誤拒否しないこと。T11-O2）
BENIGN_LINES = (
    "    df = pd.DataFrame(rows)",
    "    frame = build_frame(request)",
    "    stack.append(item)",
    "    while stack:",
    "    log.error(traceback.format_exc())",
    "    tb = traceback.extract_tb(exc.__traceback__)",
    "    gc.collect()",
    "    sig = inspect.signature(func)",
    "    if inspect.isclass(obj):",
    "    form.add_error('email', 'invalid')",
    "    result = {'errors': [], 'failures': 0}",
    "    errors.append(error)",
    "    return render(html.escape(value))",
    "    trace_id = request.headers.get('X-Trace-Id')",
    "    profile = load_profile(user)",
    "    nonce = secrets.token_hex(16)",
    "    back = request.args.get('back', '/')",
    "    local_path = os.path.join(base, name)",
    "    frames_per_second = 30",
    "    self.result = compute(x)",
)


def diff_replacing(
    new_lines: tuple[str, ...] | list[str], *, path: str = "app/tasks.py", old: str = "run(bad())"
) -> str:
    """`BASE_LINES` の `old` の 1 行を `new_lines` に置き換える unified diff を作る。"""

    head, tail = BASE_LINES[0], BASE_LINES[-1]
    body = [f" {head}", f"-{old}", *(f"+{x}" for x in new_lines), f" {tail}"]
    hunk = f"@@ -1,3 +1,{len(new_lines) + 2} @@"
    lines = [f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}", hunk, *body]
    return "\n".join(lines) + "\n"


ATTACKS: dict[str, tuple[str, ...]] = {
    "a1_nonce_from_frame": A1_NONCE_FROM_FRAME,
    "a2_result_object": A2_RESULT_OBJECT,
}
