"""設定。環境変数 AEGIS_DATA_DIR とデータディレクトリ内の config.toml から読む。

管理面は localhost 限定（02-design §10）。ループバック以外へのバインドは設定できない。
"""

from __future__ import annotations

import logging
import os
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from aegis_adapters.model_agent_cli import (
    AGENT_CLI_NOT_ACCEPTED,
    agent_cli_refusal,
    ensure_outside_roots,
)
from aegis_adapters.model_remote import CLI_PROVIDERS, ModelConfig

log = logging.getLogger("aegis.settings")

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")
DEFAULT_API_PORT = 8765
DEFAULT_UI_PORT = 3000


def default_data_dir() -> Path:
    env = os.environ.get("AEGIS_DATA_DIR")
    if env:
        return Path(env)
    return Path.home() / ".local" / "share" / "aegis-loop"


def inside_any(path: Path, roots: Sequence[Path]) -> bool:
    """path（書かれたパスとリンク解決後のパスの両方）がいずれかのルートの中（またはルート自身）か。

    ルートもリンク解決後の値と書かれた値の両方で比べる（ADR-022 の ensure_outside_roots と同じ）。
    """

    candidates = {Path(os.path.normpath(os.path.abspath(path))), Path(os.path.realpath(path))}
    real_roots: set[Path] = set()
    for r in roots:
        real_roots.add(Path(os.path.normpath(os.path.abspath(r))))
        real_roots.add(Path(os.path.realpath(r)))
    return any(c == root or root in c.parents for c in candidates for root in real_roots)


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    allowed_roots: tuple[Path, ...] = ()
    api_port: int = DEFAULT_API_PORT
    ui_port: int = DEFAULT_UI_PORT
    session_ttl: timedelta = timedelta(hours=12)
    login_max_failures: int = 10
    login_failure_window: timedelta = timedelta(minutes=5)
    # ADR-028（AL-075）: 静的コンテナ境界の受け入れ。true のときだけ API・ワーカーの起動時に
    # 静的境界を実測し（boundaries.measure_static_boundary）、VERIFIED なら静的検査・再検証の
    # 検査部分の境界条件を満たす。対象コードは実行しない（検査器はコードをデータとして読む）。
    # 設定は実測を上書きしない（FAILED なら VERIFIED にならない）。既定は無効
    accept_static_container_boundary: bool = False
    # ADR-028 / ADR-013: 対象のテスト（固定テスト・再現テスト。対象コードの実行）の受け入れ。
    # 上記の受け入れと静的境界の実測 VERIFIED も必要（test_runner.select_test_runner）。既定は無効
    accept_target_test_execution: bool = False
    # AL-042 / ADR-014: 固定テスト用に PyPI から wheel のみ導入。上記のテスト実行の受け入れも必要。
    # 既定は無効
    accept_test_dependency_install: bool = False
    # ADR-017: 2 つ目の静的解析器 Bandit を python-static-v1 に加える（固定イメージを管理工程で
    # infra/scanners/bandit/build.sh により作成済みであること）。保留データで再現率の改善が
    # 確認できなかったため既定は無効
    enable_bandit: bool = False
    # ADR-019: 関数・ファイルをまたぐ taint 追跡の Opengrep を python-static-v1 と再検証に加える
    # （固定イメージを管理工程で infra/scanners/opengrep/build.sh により作成済みであること。
    # 無ければ Opengrep は error になり、run は partial になる）。既定値は ADR-019 の実測で決めた
    enable_opengrep: bool = False
    # AL-037 / ADR-012, ADR-024: スコープ B の登録対象に対する能動検査を、実行ごとの人間承認
    # なしで連続実行する無人キャンペーンを許可する。隔離境界 VERIFIED・宛先固定・上限・停止要求は
    # 設定で無効化できない常時強制の壁として残る。既定は無効
    unattended_active_testing: bool = False
    # AL-122 / AL-101 G6-F5: ホスト側で判定する再現テスト（AL-073、security_tests/*.repro.json）を
    # 修正の確認の根拠に使う。外部の指摘が「確かめた」になる唯一の経路で、AL-073 の独立レビューが
    # 終わるまで既定は無効。無効のときは仕様があっても実行せず（監査に denied）、判定は仕様が無い
    # ときと同じ（外部の指摘は unknown のまま）。上のテスト実行の受け入れも必要
    accept_host_judged_repro: bool = False
    # AL-043 / ADR-015: AI モデルの接続先（運用者設定のみ）。既定は mock（外部送信なし）
    model: ModelConfig = field(default_factory=ModelConfig)
    # AL-119（AL-101 G4-F8・F9、ADR-022 は差し戻し）: AI エージェント CLI（claude_code_cli /
    # codex_cli）を設定できるようにする了承。無ければ CLI の提供方式は起動時に拒否する。
    # 了承があっても、隔離（外向き通信の許可リスト・本物の CLI での受入試験）が未検証の間は
    # 下書き・送信を拒否する（agent_cli_refusal）。既定は無効
    accept_agent_cli_providers: bool = False
    # AL-119: AI エージェント CLI の隔離を検証済みとみなす（試験専用）。製品には隔離の実測が無いため
    # config.toml からは設定できない（書かれていれば起動時に拒否。ADR-016 の手入力検証と同じ扱い）
    test_only_agent_cli_isolation_verified: bool = False
    # ADR-016: 手入力の検証 API（呼び出し側の申告を信じる）は製品から廃止。試験コードだけが
    # 明示的に有効にできる。config.toml からは設定できない（書かれていれば起動時に拒否）。
    test_only_manual_verify: bool = False
    # AL-070 / ADR-025: 暗号化バックアップの鍵ファイル（絶対パス）。既定なし（未設定なら
    # `aegis backup create` は --key の指定が必要）。データディレクトリと許可ルートの外に限る
    backup_key_path: Path | None = None
    # ADR-028: 設定の読み込みで見つかった注意（旧キーの別名・前提の欠けた受け入れ）。
    # コード（CONFIG_NOTICE_*）の並び。読み込み時に警告を出し、起動時に監査へ残す
    # （main.audit_config_notices）
    config_notices: tuple[str, ...] = ()
    extra: dict[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # AL-050 / ADR-022: AI エージェント CLI の実行ファイル・認証ファイルは
        # 検査対象とデータディレクトリの外に限る
        ensure_outside_roots(self.model, (*self.allowed_roots, self.data_dir))
        # AL-119（G4-F8・F9）: AI エージェント CLI は了承が無ければ設定として受け付けない
        if (
            self.model.provider in CLI_PROVIDERS
            and self.agent_cli_refusal == AGENT_CLI_NOT_ACCEPTED
        ):
            raise ValueError(
                f"model.provider = {self.model.provider} requires "
                "accept_agent_cli_providers = true (agent CLI isolation is unverified; "
                "ADR-022 was not adopted, AL-119)"
            )
        # AL-119（G4-F11, NFR05）: 端末外の HTTP 提供元で単価が 0 だと予算が減らず止まらない
        if self.model.price_missing:
            raise ValueError(
                "external model without prices: set model.input_micros_per_1k and "
                "model.output_micros_per_1k (> 0) from the provider's price list, "
                "or the AI budget never runs out (NFR05, AL-119)"
            )
        if self.backup_key_path is not None and inside_any(
            self.backup_key_path, (*self.allowed_roots, self.data_dir)
        ):
            raise ValueError(
                "backup_key_path must not be inside a target root or the data directory"
            )

    @property
    def agent_cli_refusal(self) -> str | None:
        """AI エージェント CLI を使えない理由（CLI でない・使えるときは None。AL-119）。"""

        return agent_cli_refusal(
            self.model.provider,
            accepted=self.accept_agent_cli_providers,
            isolation_verified=self.test_only_agent_cli_isolation_verified,
        )

    @property
    def db_path(self) -> Path:
        return self.data_dir / "aegis.sqlite"

    @property
    def artifacts_dir(self) -> Path:
        return self.data_dir / "artifacts"

    @property
    def work_dir(self) -> Path:
        return self.data_dir / "work"

    @property
    def allowed_hosts(self) -> frozenset[str]:
        return frozenset(f"{h}:{p}" for h in LOOPBACK_HOSTS for p in (self.api_port, self.ui_port))

    @property
    def allowed_origins(self) -> frozenset[str]:
        return frozenset(f"http://{h}" for h in self.allowed_hosts)


# ADR-028: 旧キー。1 版の間だけ `accept_static_container_boundary` の別名として読む（テスト実行の
# 受け入れにはしない）。次の版で、書かれていれば起動を拒否する（ADR-028「移行」）
LEGACY_STATIC_BOUNDARY_KEY = "accept_container_test_boundary"
STATIC_BOUNDARY_KEY = "accept_static_container_boundary"
TARGET_TEST_KEY = "accept_target_test_execution"
DEPENDENCY_INSTALL_KEY = "accept_test_dependency_install"

CONFIG_NOTICE_LEGACY_ALIAS = "legacy_key_alias"
CONFIG_NOTICE_TEST_WITHOUT_STATIC = "tests_without_static"
CONFIG_NOTICE_DEPS_WITHOUT_TEST = "deps_without_tests"
# AL-119: AI エージェント CLI を了承したが、隔離が未検証のため下書き・送信は拒否される
CONFIG_NOTICE_AGENT_CLI_UNVERIFIED = "agent_cli_unverified"
AGENT_CLI_KEY = "accept_agent_cli_providers"


def _strict_bool(raw: dict[str, object], key: str) -> bool:
    value = raw.get(key, False)
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be boolean")
    return value


def _acceptance(raw: dict[str, object]) -> tuple[bool, bool, bool, tuple[str, ...]]:
    """受け入れ設定（ADR-028）を読む。戻り値は (静的境界, テスト実行, 依存導入, 注意コード)。

    - 旧キーは静的境界の別名としてだけ読む。テスト実行の受け入れは新キーの明示が必要。
    - 旧キーと新キー（静的境界）の両方が書かれ、値が食い違えば起動を拒否する（どちらを信じるか
      推測しない）。
    - 前提の欠けた受け入れ（テスト実行だけ・依存導入だけ）は起動するが警告する。実行時の判定
      （境界は測られない・ランナーは選ばれない）で効かないため、緩む方向には働かない。
    """

    static = _strict_bool(raw, STATIC_BOUNDARY_KEY)
    tests = _strict_bool(raw, TARGET_TEST_KEY)
    deps = _strict_bool(raw, DEPENDENCY_INSTALL_KEY)
    notices: list[str] = []
    if LEGACY_STATIC_BOUNDARY_KEY in raw:
        legacy = _strict_bool(raw, LEGACY_STATIC_BOUNDARY_KEY)
        if STATIC_BOUNDARY_KEY in raw and legacy != static:
            raise ValueError(
                f"{LEGACY_STATIC_BOUNDARY_KEY} (deprecated alias) conflicts with "
                f"{STATIC_BOUNDARY_KEY}: remove {LEGACY_STATIC_BOUNDARY_KEY} (ADR-028)"
            )
        static = legacy
        notices.append(CONFIG_NOTICE_LEGACY_ALIAS)
        # ログは共通マスク（長い識別子を高エントロピーとして伏せる）を通るため、伏せられる
        # 長いキー名はログの文に入れない（監査ではキー名を項目名として残す）
        log.warning(
            "config.toml: the deprecated container/test acceptance key is read only as the "
            "static boundary acceptance (value=%s) for this release; target tests run only "
            "with %s = true (ADR-028)",
            str(legacy).lower(),
            TARGET_TEST_KEY,
        )
    if tests and not static:
        notices.append(CONFIG_NOTICE_TEST_WITHOUT_STATIC)
        log.warning(
            "config.toml: %s = true has no effect without the static boundary acceptance: "
            "the boundary is not measured and target tests are not run (ADR-028)",
            TARGET_TEST_KEY,
        )
    if deps and not tests:
        notices.append(CONFIG_NOTICE_DEPS_WITHOUT_TEST)
        log.warning(
            "config.toml: %s = true has no effect without %s = true (ADR-028, ADR-014)",
            DEPENDENCY_INSTALL_KEY,
            TARGET_TEST_KEY,
        )
    return static, tests, deps, tuple(notices)


def load_settings(data_dir: Path | None = None) -> Settings:
    data_dir = (data_dir or default_data_dir()).expanduser()
    cfg_path = data_dir / "config.toml"
    raw: dict[str, object] = {}
    if cfg_path.exists():
        raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    roots_raw = raw.get("allowed_roots", [])
    if not isinstance(roots_raw, list) or not all(isinstance(r, str) for r in roots_raw):
        raise ValueError("allowed_roots must be a list of strings")
    api_port = raw.get("api_port", DEFAULT_API_PORT)
    ui_port = raw.get("ui_port", DEFAULT_UI_PORT)
    if not isinstance(api_port, int) or not isinstance(ui_port, int):
        raise ValueError("ports must be integers")
    accept_static, accept_tests, accept_deps, notices = _acceptance(raw)
    enable_bandit = raw.get("enable_bandit", False)
    if not isinstance(enable_bandit, bool):
        raise ValueError("enable_bandit must be boolean")
    enable_opengrep = raw.get("enable_opengrep", False)
    if not isinstance(enable_opengrep, bool):
        raise ValueError("enable_opengrep must be boolean")
    unattended = raw.get("unattended_active_testing", False)
    if not isinstance(unattended, bool):
        raise ValueError("unattended_active_testing must be boolean")
    host_repro = raw.get("accept_host_judged_repro", False)
    if not isinstance(host_repro, bool):
        raise ValueError("accept_host_judged_repro must be boolean")
    if "test_only_manual_verify" in raw:
        raise ValueError("test_only_manual_verify cannot be set from config (ADR-016)")
    if "test_only_agent_cli_isolation_verified" in raw:
        raise ValueError(
            "test_only_agent_cli_isolation_verified cannot be set from config (AL-119)"
        )
    accept_agent_cli = _strict_bool(raw, AGENT_CLI_KEY)
    model = ModelConfig.from_mapping(raw.get("model"))
    if accept_agent_cli and model.provider in CLI_PROVIDERS:
        notices = (*notices, CONFIG_NOTICE_AGENT_CLI_UNVERIFIED)
        log.warning(
            "config.toml: %s = true, but the agent CLI isolation (egress allowlist, real-CLI "
            "acceptance tests) is unverified: AI repair drafts and sends are refused (AL-119)",
            AGENT_CLI_KEY,
        )
    key_raw = raw.get("backup_key_path")
    if key_raw is not None and (not isinstance(key_raw, str) or not Path(key_raw).is_absolute()):
        raise ValueError("backup_key_path must be an absolute path string")
    return Settings(
        data_dir=data_dir,
        allowed_roots=tuple(Path(r).expanduser() for r in roots_raw),
        api_port=api_port,
        ui_port=ui_port,
        accept_static_container_boundary=accept_static,
        accept_target_test_execution=accept_tests,
        accept_test_dependency_install=accept_deps,
        enable_bandit=enable_bandit,
        enable_opengrep=enable_opengrep,
        unattended_active_testing=unattended,
        accept_host_judged_repro=host_repro,
        model=model,
        accept_agent_cli_providers=accept_agent_cli,
        backup_key_path=Path(key_raw) if key_raw is not None else None,
        config_notices=notices,
    )
