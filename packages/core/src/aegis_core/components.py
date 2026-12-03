"""実際に動く部品の台帳（AL-074 / ADR-027 採用、NFR01 NFR02 T02 T03）。

``permissions.py`` の権限表は設計上の宣言で、実行時には強制していない。この台帳は、製品コードが
実際に起動する外部プロセス・コンテナと、外へ届く通信の到達先を 1 か所に列挙する。

- 部品ごとに: 目的、動く場所（ホストのプロセス・コンテナ・同じプロセス内）、ネットワークの到達先、
  コンテナなら ``--network`` に渡す値、対応する ``Principal``、使う ``Capability``、起動箇所。
- 権限表と食い違うもの（Principal が無い、表に無い資源を使う、外向き通信を持つ）は、根拠の ADR と
  理由を持つ ``Deviation`` を必須とする。
- 製品コードの全起動箇所（``subprocess``・``os.exec*`` 等・``aegis_adapters.containers`` の起動
  補助・外向き HTTP の起点）は、いずれかの部品の ``call_sites`` に載っていなければならない。
  照合は ``tests/unit/test_components.py``（AST で数え上げ）。台帳なしで起動箇所を足すと
  試験が落ちる。
- 台帳は宣言の一覧であり、起動を止める強制ではない（ADR-027 の残るリスク）。

起動箇所は ``(モジュール, 関数の限定名, 呼び出し先の完全名, 同じ関数内での出現順)`` で表す。
行番号は使わない（無関係な編集で壊れないように）。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from .permissions import PERMISSIONS, Capability, Principal


class Placement(StrEnum):
    HOST_PROCESS = "host_process"  # ホスト上の子プロセス（AEGIS と同じ OS ユーザー）
    CONTAINER = "container"  # docker run で起動する使い捨てコンテナ
    IN_PROCESS = "in_process"  # AEGIS のプロセス自身（子プロセスを作らない）


class NetworkReach(StrEnum):
    NONE = "none"  # 網なし（コンテナは --network none）
    LOCAL_ONLY = "local_only"  # 端末内だけ（Docker デーモンのソケット・ローカルの git リポジトリ）
    TARGET_NETNS = "target_netns"  # ラボの対象コンテナの netns だけ（--network container:<対象>）
    MODEL_ENDPOINT = "model_endpoint"  # 運用者が設定したモデルの接続先（HTTP）だけ
    PYPI = "pypi"  # PyPI（取得先は引数で固定。ホストの網を使い、宛先は強制していない）
    PROVIDER_VIA_CLI = "provider_via_cli"  # ホストの CLI が自分の提供元へ通信（宛先は制限しない）
    BRIDGE = "bridge"  # Docker の既定ブリッジ（宛先は制限しない）


# 宛先を AEGIS が強制していない一般的な外向き通信。持つ部品は NETWORK_EGRESS を使うと宣言する。
EGRESS_REACHES: Final = frozenset(
    {NetworkReach.PYPI, NetworkReach.PROVIDER_VIA_CLI, NetworkReach.BRIDGE}
)

# コンテナの --network に「対象の netns」を渡す部品の宣言値（実際の値は container:<対象の名前>）。
NETNS_OF_TARGET: Final = "container:"


@dataclass(frozen=True)
class CallSite:
    module: str  # 例: "aegis_api.gitsafe"
    function: str  # 関数の限定名。例: "DockerLabRunner.probe"
    callee: str  # 呼び出し先の完全名。例: "subprocess.run"
    ordinal: int = 0  # 同じ関数内で同じ呼び出し先が複数あるときの出現順（0 始まり）


@dataclass(frozen=True)
class Deviation:
    """権限表からの既知の逸脱。根拠の ADR（docs/adr/README.md に載る ID）と理由を持つ。"""

    adrs: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class Component:
    id: str
    purpose: str
    placement: Placement
    network: NetworkReach
    principal: Principal | None
    uses: frozenset[Capability]
    call_sites: tuple[CallSite, ...] = ()
    # コンテナの --network に渡す値（コンテナ以外は None）。NETNS_OF_TARGET は前方一致。
    docker_network: str | None = None
    # コンテナ名の接頭辞（containers.container_name の用途、またはラボの対象の固定名）。
    container_names: tuple[str, ...] = ()
    deviation: Deviation | None = None
    # 既定の設定で使われるか。外向き通信の逸脱は既定で無効であること（ADR-027 推奨 3）。
    default_enabled: bool = True
    enabled_by: str = ""  # 有効にする設定・経路（説明）


def _site(module: str, function: str, callee: str, ordinal: int = 0) -> CallSite:
    return CallSite(module, function, callee, ordinal)


_RUN = "subprocess.run"
_POPEN = "subprocess.Popen"
_RUN_CONTAINER = "aegis_adapters.containers.run_container"
_STOP_CONTAINER = "aegis_adapters.containers.stop_container"
_BUILD_OPENER = "urllib.request.build_opener"

_ADR005_OVERLAP: Final = Deviation(
    adrs=("ADR-005", "ADR-027"),
    reason=(
        "API とワーカーの権限の重なり（ADR-027 Q4 で既知の例外として受け入れ）。"
        "プロセス分離は未実施で、ADR-005 の権限分離は部品の責務の分離にとどまる"
    ),
)

_SEMGREP_RUN = _site("aegis_adapters.semgrep", "DockerRunner.run", _RUN_CONTAINER)
_AGENT_CLI_POPEN = _site("aegis_adapters.model_agent_cli", "run_cli", _POPEN)

COMPONENTS: tuple[Component, ...] = (
    # --- プロセス（起動箇所は持たない。資源の重なりを例外として明記する） ---
    Component(
        id="management_api_process",
        purpose=(
            "管理 API（aegis serve）。DB・修正ブランチに加え、起動時の静的境界の測定と"
            " verify-run でコンテナを起動し、HTTP のモデル送信も同じプロセスから行う"
        ),
        placement=Placement.HOST_PROCESS,
        network=NetworkReach.MODEL_ENDPOINT,
        principal=Principal.MANAGEMENT_API,
        uses=frozenset(
            {
                Capability.MANAGEMENT_DB,
                Capability.WRITE_REPAIR_BRANCH,
                Capability.CONTAINER_RUNTIME,
                Capability.EXTERNAL_AI_API,
            }
        ),
        deviation=_ADR005_OVERLAP,
    ),
    Component(
        id="worker_process",
        purpose="ワーカー（aegis worker）。検査コンテナを起動し、管理 DB も開く",
        placement=Placement.HOST_PROCESS,
        network=NetworkReach.LOCAL_ONLY,
        principal=Principal.WORKER_CONTROLLER,
        uses=frozenset({Capability.CONTAINER_RUNTIME, Capability.MANAGEMENT_DB}),
        deviation=_ADR005_OVERLAP,
    ),
    # --- ホストの子プロセス ---
    Component(
        id="docker_client",
        purpose=(
            "docker CLI（ホスト）。呼び出し側が組み立てた docker run の実行、時間切れ・例外時の"
            " kill / rm -f / container inspect、使い捨ての確認（container inspect、AL-122）、"
            "ブリッジのゲートウェイの確認（network inspect）、"
            "取消・時間の上限での実行中のコンテナの停止と、起動時の清掃での aegis- のコンテナの"
            "一覧（ps・container inspect）と停止（AL-117）"
        ),
        placement=Placement.HOST_PROCESS,
        network=NetworkReach.LOCAL_ONLY,
        principal=Principal.WORKER_CONTROLLER,
        uses=frozenset({Capability.CONTAINER_RUNTIME}),
        call_sites=(
            _site("aegis_adapters.containers", "_docker", _RUN),
            _site("aegis_adapters.containers", "run_container", _RUN),
            _site("aegis_adapters.containers", "run_container", _STOP_CONTAINER),
            _site("aegis_adapters.containers", "ContainerScope.stop_all", _STOP_CONTAINER),
            # AL-122: 境界プローブ ephemeral_cleanup で、終了後に残っていたコンテナの片付け
            _site("aegis_api.boundary_check", "_measure_cleanup", _STOP_CONTAINER),
            _site("aegis_api.boundary_check", "docker_host_ips", _RUN),
            _site("aegis_api.lifecycle", "_remove_containers", _STOP_CONTAINER),
        ),
    ),
    Component(
        id="git_reader",
        purpose=(
            "gitsafe の git（ホスト）。登録リポジトリから rev-parse / cat-file / ls-tree だけで"
            "承認コミットを読み、スナップショットを作る（protocol.allow=never・フック無効）。"
            "登録の検査で設定ファイルの一覧（config --list --file）を読む。転送方式はすべて never、"
            "遅延取得は無効（AL-114 再レビュー R1-N2）"
        ),
        placement=Placement.HOST_PROCESS,
        network=NetworkReach.LOCAL_ONLY,
        principal=Principal.MANAGEMENT_API,
        uses=frozenset({Capability.READ_TARGET_SNAPSHOT}),
        call_sites=(_site("aegis_api.gitsafe", "run_git", _RUN),),
        deviation=Deviation(
            adrs=("ADR-005", "ADR-027"),
            reason=(
                "スナップショットを作る側（管理 API・ワーカー）が登録リポジトリを読む。"
                "表の MANAGEMENT_API は対象の読み取りを持たない（固定サブコマンドのみ、TH07）"
            ),
        ),
    ),
    Component(
        id="dependency_installer",
        purpose="固定テスト用の依存導入（uv pip install、wheel のみ、取得先は PyPI に固定）",
        placement=Placement.HOST_PROCESS,
        network=NetworkReach.PYPI,
        principal=None,
        uses=frozenset({Capability.NETWORK_EGRESS}),
        call_sites=(_site("aegis_api.test_deps", "UvInstaller.install", _RUN),),
        deviation=Deviation(
            adrs=("ADR-014", "ADR-027"),
            reason=(
                "表に無いホストからの外向き通信（PyPI）。宛先は引数で固定するだけで強制していない。"
                "コンテナへの移設と中継プロキシは後続（ADR-027 Q3）"
            ),
        ),
        default_enabled=False,
        enabled_by=(
            "settings.accept_test_dependency_install（accept_static_container_boundary・"
            "accept_target_test_execution・静的境界 VERIFIED も必要、ADR-028）"
        ),
    ),
    Component(
        id="claude_code_cli",
        purpose="利用者の Claude Code CLI（ホストの子プロセス）でモデルを呼ぶ",
        placement=Placement.HOST_PROCESS,
        network=NetworkReach.PROVIDER_VIA_CLI,
        principal=Principal.MODEL_ADAPTER,
        uses=frozenset({Capability.EXTERNAL_AI_API, Capability.NETWORK_EGRESS}),
        call_sites=(_AGENT_CLI_POPEN,),
        deviation=Deviation(
            adrs=("ADR-022", "ADR-027"),
            reason=(
                "CLI 自身が提供元へ通信し、宛先を AEGIS は制限できない（ホストの網）。"
                "道具の無効化は CLI に依存する"
            ),
        ),
        default_enabled=False,
        enabled_by=(
            "[model] provider = claude_code_cli と accept_agent_cli_providers = true。"
            "さらに隔離の検証が要り、製品には実測が無いため送信は常に拒否"
            "（AL-119、ADR-022 差し戻し）"
        ),
    ),
    # --- 同じプロセス内の外向き HTTP ---
    Component(
        id="model_http",
        purpose=(
            "HTTP のモデルアダプター（openai_compatible / anthropic）。運用者設定の接続先へ POST"
        ),
        placement=Placement.IN_PROCESS,
        network=NetworkReach.MODEL_ENDPOINT,
        principal=Principal.MODEL_ADAPTER,
        uses=frozenset({Capability.EXTERNAL_AI_API}),
        call_sites=(_site("aegis_adapters.model_remote", "post_json", _BUILD_OPENER),),
        default_enabled=False,
        enabled_by="[model] provider = openai_compatible / anthropic",
    ),
    # --- コンテナ（検査器） ---
    Component(
        id="semgrep",
        purpose="Semgrep の静的検査（ラッパー推定の前処理を含む）",
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=Principal.SCANNER,
        uses=frozenset({Capability.READ_TARGET_SNAPSHOT}),
        call_sites=(_SEMGREP_RUN,),
        docker_network="none",
        container_names=("aegis-semgrep-",),
    ),
    Component(
        id="codemap",
        purpose="コードの地図の抽出（Semgrep の固定イメージの python3 -I -B で解析器を実行）",
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=Principal.SCANNER,
        uses=frozenset({Capability.READ_TARGET_SNAPSHOT}),
        call_sites=(_SEMGREP_RUN,),
        docker_network="none",
        container_names=("aegis-semgrep-",),
        default_enabled=False,
        enabled_by="scripts/codemap_*.py（AI 深掘り監査の試作）。製品の API・CLI からは未配線",
    ),
    Component(
        id="gitleaks",
        purpose="Gitleaks の秘密情報検査",
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=Principal.SCANNER,
        uses=frozenset({Capability.READ_TARGET_SNAPSHOT}),
        call_sites=(_site("aegis_adapters.gitleaks", "GitleaksDockerRunner.run", _RUN_CONTAINER),),
        docker_network="none",
        container_names=("aegis-gitleaks-",),
    ),
    Component(
        id="trivy_scan",
        purpose="Trivy の依存脆弱性検査（取得済み DB を読み取り専用で渡す、オフライン）",
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=Principal.SCANNER,
        uses=frozenset({Capability.READ_TARGET_SNAPSHOT}),
        call_sites=(_site("aegis_adapters.trivy", "DockerTrivyRunner.run", _RUN_CONTAINER),),
        docker_network="none",
        container_names=("aegis-trivy-",),
    ),
    Component(
        id="bandit",
        purpose="Bandit の静的検査（既定は無効）",
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=Principal.SCANNER,
        uses=frozenset({Capability.READ_TARGET_SNAPSHOT}),
        call_sites=(_site("aegis_adapters.bandit", "BanditDockerRunner.run", _RUN_CONTAINER),),
        docker_network="none",
        container_names=("aegis-bandit-",),
        default_enabled=False,
        enabled_by="settings.enable_bandit",
    ),
    Component(
        id="opengrep",
        purpose="Opengrep の関数・ファイルをまたぐ taint 追跡（既定は無効）",
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=Principal.SCANNER,
        uses=frozenset({Capability.READ_TARGET_SNAPSHOT}),
        call_sites=(_site("aegis_adapters.opengrep", "OpengrepDockerRunner.run", _RUN_CONTAINER),),
        docker_network="none",
        container_names=("aegis-opengrep-",),
        default_enabled=False,
        enabled_by="settings.enable_opengrep",
    ),
    Component(
        id="trivy_db_fetch",
        purpose=(
            "Trivy の脆弱性 DB の取得（信頼済み管理工程）。コンテナ自身は DB をネットワーク越しに"
            "取得するが、イメージは取得しない（--pull never）"
        ),
        placement=Placement.CONTAINER,
        network=NetworkReach.BRIDGE,
        principal=None,
        uses=frozenset({Capability.NETWORK_EGRESS}),
        call_sites=(_site("aegis_adapters.trivy", "fetch_db", _RUN_CONTAINER),),
        docker_network="bridge",
        container_names=("aegis-trivy-db-",),
        deviation=Deviation(
            adrs=("ADR-007", "ADR-027"),
            reason=(
                "管理工程として DB の取得元へ通信する（宛先は制限しない）。製品の API・CLI からは"
                "呼ばれず、試験（tests/integration/test_trivy_docker.py）からだけ使う"
            ),
        ),
        default_enabled=False,
        enabled_by="管理工程（製品の API・CLI からは未配線）",
    ),
    # --- コンテナ（境界の測定・能動検査ラボ） ---
    Component(
        id="boundary_probe",
        purpose="静的コンテナ境界の測定プローブ（busybox、境界が守られているかだけを測る）",
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=Principal.SCANNER,
        uses=frozenset(),
        call_sites=(_site("aegis_api.boundary_check", "DockerRunner.run", _RUN_CONTAINER),),
        docker_network="none",
        container_names=("aegis-probe-",),
        default_enabled=False,
        enabled_by=(
            "settings.accept_static_container_boundary（API・CLI の起動時に測る。"
            "旧キー accept_container_test_boundary はこの別名、ADR-028）"
        ),
    ),
    Component(
        id="lab_probe",
        purpose="能動検査ラボの境界の測定・起動待ちのプローブ（対象の netns に参加）",
        placement=Placement.CONTAINER,
        network=NetworkReach.TARGET_NETNS,
        principal=Principal.SCANNER,
        uses=frozenset(),
        # AL-122: 起動テンプレートを `_launch` に分け、プローブと使い捨ての測定で共有する
        call_sites=(_site("aegis_api.boundary_check", "DockerLabRunner._launch", _RUN_CONTAINER),),
        docker_network=NETNS_OF_TARGET,
        container_names=("aegis-lab-probe-",),
        deviation=Deviation(
            adrs=("ADR-024",),
            reason=(
                "対象の netns だけへの到達は表に無い"
                "（外部・ホスト・メタデータへは届かないことを測る）"
            ),
        ),
        default_enabled=False,
        enabled_by="能動検査（ライブラリのみ、API・CLI からは未配線）",
    ),
    Component(
        id="lab_target_fixed",
        purpose="境界測定用の固定の対象（busybox の httpd、ループバックの固定ポート）",
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=None,
        uses=frozenset(),
        call_sites=(
            _site("aegis_api.boundary_check", "docker_container_lab", _RUN, 0),
            # ラボの対象の後始末（kill → rm -f → 確認。AL-117）。app_lab_target と共用
            _site("aegis_api.boundary_check", "_remove_lab_target", _STOP_CONTAINER),
        ),
        docker_network="none",
        container_names=("aegis-lab-target-",),
        deviation=Deviation(
            adrs=("ADR-024",),
            reason="ラボの対象は表に Principal が無い（--network none・資源なしで起動）",
        ),
        default_enabled=False,
        enabled_by="能動検査（ライブラリ・試験のみ）",
    ),
    Component(
        id="app_lab_target",
        purpose=(
            "利用者が用意した対象イメージ（ダイジェスト参照、ローカルにあるものだけ）を"
            "能動検査ラボの対象として起動する"
        ),
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=None,
        uses=frozenset(),
        call_sites=(
            _site("aegis_api.boundary_check", "_require_local_image", _RUN),
            _site("aegis_api.boundary_check", "docker_app_lab", _RUN, 0),
            # 後始末は _remove_lab_target（lab_target_fixed に登録。AL-117）
        ),
        docker_network="none",
        container_names=("aegis-app-target-",),
        deviation=Deviation(
            adrs=("ADR-012", "ADR-024"),
            reason=(
                "ラボの対象（利用者のアプリ）は表に Principal が無い"
                "（--network none・読み取り専用マウントのみ）"
            ),
        ),
        default_enabled=False,
        enabled_by="能動検査（ライブラリのみ、API・CLI からは未配線）",
    ),
    Component(
        id="netns_tester",
        purpose="固定の能動検査器（対象の netns に参加し、送信ごとにホストの許可を得て送る）",
        placement=Placement.CONTAINER,
        network=NetworkReach.TARGET_NETNS,
        principal=Principal.SCANNER,
        uses=frozenset(),
        call_sites=(
            _site("aegis_api.active_netns", "run_active_probes_in_netns", _POPEN),
            _site("aegis_api.active_netns", "run_active_probes_in_netns", _STOP_CONTAINER),
            # コンテナ内で実行される検査器のソース（active_tester.py）の送信
            _site("aegis_adapters.active_tester", "_fetch", _BUILD_OPENER),
        ),
        docker_network=NETNS_OF_TARGET,
        container_names=("aegis-tester-",),
        deviation=Deviation(
            adrs=("ADR-012", "ADR-024"),
            reason="対象の netns だけへの送信は表に無い（宛先はラボの対象に固定）",
        ),
        default_enabled=False,
        enabled_by="能動検査（ライブラリのみ、API・CLI からは未配線）",
    ),
    # --- コンテナ（検証・モデル） ---
    Component(
        id="test_runner",
        purpose="固定テスト・再現テストの実行（対象コードを実行する。ADR-013 の残リスク）",
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=Principal.VERIFIER,
        uses=frozenset({Capability.READ_TARGET_SNAPSHOT}),
        call_sites=(
            _site("aegis_api.test_runner", "ContainerUnittestRunner._invoke", _RUN_CONTAINER),
        ),
        docker_network="none",
        container_names=("aegis-test-",),
        default_enabled=False,
        enabled_by=(
            "settings.accept_target_test_execution と accept_static_container_boundary"
            "（静的境界 VERIFIED も必要、ADR-028）"
        ),
    ),
    Component(
        id="host_repro_executor",
        purpose=(
            "host-judged repro executor: ホスト側で判定する再現テスト"
            "（security_tests/*.repro.json）の固定の実行器（AL-073 / ADR-026 案 G）。"
            "対象コードを実行し、観測だけを返す"
        ),
        placement=Placement.CONTAINER,
        network=NetworkReach.NONE,
        principal=Principal.VERIFIER,
        uses=frozenset({Capability.READ_TARGET_SNAPSHOT}),
        call_sites=(
            _site(
                "aegis_api.test_runner", "ContainerUnittestRunner.run_host_repro", _RUN_CONTAINER
            ),
        ),
        docker_network="none",
        container_names=("aegis-host-repro-",),
        default_enabled=False,
        enabled_by=(
            "settings.accept_target_test_execution と accept_static_container_boundary"
            "（静的境界 VERIFIED も必要、ADR-028。固定テストと同じランナーの選択）"
        ),
    ),
    Component(
        id="codex_cli_container",
        purpose=(
            "利用者の Codex CLI を強化したコンテナで実行する（認証ファイル 1 つだけを読み取り専用）"
        ),
        placement=Placement.CONTAINER,
        network=NetworkReach.BRIDGE,
        principal=Principal.MODEL_ADAPTER,
        uses=frozenset({Capability.EXTERNAL_AI_API, Capability.NETWORK_EGRESS}),
        call_sites=(
            _AGENT_CLI_POPEN,
            _site(
                "aegis_adapters.model_agent_cli",
                "CodexCliModel._command._kill_container",
                _STOP_CONTAINER,
            ),
        ),
        docker_network="bridge",
        container_names=("aegis-codex-",),
        deviation=Deviation(
            adrs=("ADR-022", "ADR-027"),
            reason=(
                "既定のブリッジで宛先を制限しない外向き通信。集約プロキシ（宛先を提供元に限る）は"
                "後続（ADR-027 Q3）"
            ),
        ),
        default_enabled=False,
        enabled_by=(
            "[model] provider = codex_cli と accept_agent_cli_providers = true。"
            "さらに隔離の検証が要り、製品には実測が無いため送信は常に拒否"
            "（AL-119、ADR-022 差し戻し）"
        ),
    ),
)

BY_ID: Final[Mapping[str, Component]] = {c.id: c for c in COMPONENTS}


def requires_deviation(c: Component) -> tuple[str, ...]:
    """権限表と食い違う点（空なら表どおり）。食い違いがあれば ``deviation`` が必要。"""

    problems: list[str] = []
    if c.principal is None:
        problems.append("no principal in the permissions table")
    else:
        extra = c.uses - PERMISSIONS[c.principal]
        if extra:
            problems.append("uses " + ",".join(sorted(extra)) + f" beyond {c.principal}")
    if c.network in EGRESS_REACHES:
        problems.append(f"general egress ({c.network})")
    if c.network is NetworkReach.TARGET_NETNS:
        problems.append("reaches the lab target netns")
    return tuple(problems)


def all_call_sites() -> frozenset[CallSite]:
    return frozenset(s for c in COMPONENTS for s in c.call_sites)
