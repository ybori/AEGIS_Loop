"""設定。環境変数 AEGIS_DATA_DIR とデータディレクトリ内の config.toml から読む。

管理面は localhost 限定（02-design §10）。ループバック以外へのバインドは設定できない。
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from aegis_adapters.model_agent_cli import ensure_outside_roots
from aegis_adapters.model_remote import ModelConfig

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
    # ADR-013: 固定テスト実行（対象コードの実行）のコンテナ境界を人間が明示的に受け入れる設定。
    # 静的コンテナ境界の実測もこれが true のときだけ行う（boundaries.measure_static_boundary、
    # 脅威モデル §8 G7）。既定は無効
    accept_container_test_boundary: bool = False
    # AL-042 / ADR-014: 固定テスト用に PyPI から wheel のみ導入。上記の受け入れも必要。既定は無効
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
    # AL-043 / ADR-015: AI モデルの接続先（運用者設定のみ）。既定は mock（外部送信なし）
    model: ModelConfig = field(default_factory=ModelConfig)
    # ADR-016: 手入力の検証 API（呼び出し側の申告を信じる）は製品から廃止。試験コードだけが
    # 明示的に有効にできる。config.toml からは設定できない（書かれていれば起動時に拒否）。
    test_only_manual_verify: bool = False
    # AL-070 / ADR-025: 暗号化バックアップの鍵ファイル（絶対パス）。既定なし（未設定なら
    # `aegis backup create` は --key の指定が必要）。データディレクトリと許可ルートの外に限る
    backup_key_path: Path | None = None
    extra: dict[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # AL-050 / ADR-022: AI エージェント CLI の実行ファイル・認証ファイルは
        # 検査対象とデータディレクトリの外に限る
        ensure_outside_roots(self.model, (*self.allowed_roots, self.data_dir))
        if self.backup_key_path is not None and inside_any(
            self.backup_key_path, (*self.allowed_roots, self.data_dir)
        ):
            raise ValueError(
                "backup_key_path must not be inside a target root or the data directory"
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
    accept = raw.get("accept_container_test_boundary", False)
    if not isinstance(accept, bool):
        raise ValueError("accept_container_test_boundary must be boolean")
    accept_deps = raw.get("accept_test_dependency_install", False)
    if not isinstance(accept_deps, bool):
        raise ValueError("accept_test_dependency_install must be boolean")
    enable_bandit = raw.get("enable_bandit", False)
    if not isinstance(enable_bandit, bool):
        raise ValueError("enable_bandit must be boolean")
    enable_opengrep = raw.get("enable_opengrep", False)
    if not isinstance(enable_opengrep, bool):
        raise ValueError("enable_opengrep must be boolean")
    unattended = raw.get("unattended_active_testing", False)
    if not isinstance(unattended, bool):
        raise ValueError("unattended_active_testing must be boolean")
    if "test_only_manual_verify" in raw:
        raise ValueError("test_only_manual_verify cannot be set from config (ADR-016)")
    model = ModelConfig.from_mapping(raw.get("model"))
    key_raw = raw.get("backup_key_path")
    if key_raw is not None and (not isinstance(key_raw, str) or not Path(key_raw).is_absolute()):
        raise ValueError("backup_key_path must be an absolute path string")
    return Settings(
        data_dir=data_dir,
        allowed_roots=tuple(Path(r).expanduser() for r in roots_raw),
        api_port=api_port,
        ui_port=ui_port,
        accept_container_test_boundary=accept,
        accept_test_dependency_install=accept_deps,
        enable_bandit=enable_bandit,
        enable_opengrep=enable_opengrep,
        unattended_active_testing=unattended,
        model=model,
        backup_key_path=Path(key_raw) if key_raw is not None else None,
    )
