# AL-060 画面の中継経由でも Host・転送元を検査する記録

- 実施日: 2026-12-01 / 基準コミット: ee8f314 / 要件: NFR02 / テスト: T19 / 起点: AL-054 の L-3
- 環境: linux/amd64, Python 3.13.18, FastAPI 0.165.0, Starlette 1.10.0, uvicorn 0.55.0,
  Node v22.23.5, Next.js 16.4.6（`apps/web/package-lock.json` のまま。依存の追加・更新なし）, curl 8.5.0,
  Playwright 1.63.0（環境に入っているもの。依存には加えていない）
- 実装:
  - API: `apps/api/src/aegis_api/security.py`（X-Forwarded-Host の検査、Forwarded の拒否）
  - 画面: `apps/web/proxy.ts`（新規。Host と接続元の検査）、`apps/web/next.config.ts`（利用者の X-Forwarded-For を中継しない）
  - 試験: `tests/integration/test_proxy_host_check.py`（新規、38 件、全件 `pytest.mark.safety`）

## 指摘（L-3）
`next.config.ts` の rewrite（Next.js 内部で httpxy を `changeOrigin: true` で使う）が Host を
`127.0.0.1:<api_port>` に書き換えるため、API の Host 許可一覧（DNS リバインディング対策）は中継経由の要求に
効かない。また中継は X-Forwarded-For を付けず、利用者が送った値をそのまま通すため、AL-046 の転送元検査
（中継がループバック以外に公開された場合の多重防御）も効かない。

## Next.js 16.4.6 の中継の振る舞い（ソースと実測）

### ソースで確かめたこと（`apps/web/node_modules/next/dist/`）
- `server/lib/router-utils/proxy-request.js`: 外部への rewrite は httpxy の `ProxyServer` に
  `changeOrigin: true`、`headers: { 'x-forwarded-host': req.headers.host || '' }` を渡す。`xfwd` は指定しない。
- `compiled/httpxy/index.js` の `setupOutgoing`: 送る見出しは受け取った見出しの写しに `options.headers` を
  上書きしたもの。つまり **X-Forwarded-Host は常に元の Host で上書き**され、X-Forwarded-For・X-Forwarded-Proto・
  X-Forwarded-Port・Forwarded・X-Real-IP は利用者の値がそのまま通る。`changeOrigin` で Host は転送先になる。
- `server/base-server.js` の `handleRequest`: `x-forwarded-host/port/proto/for` を `??=`（**無いときだけ**）で
  設定する。`x-forwarded-for` には接続元ソケットのアドレスが入る。
- `server/lib/router-utils/resolve-routes.js`: 外部 rewrite はこの関数の結果で `router-server.js` が直接中継する。
  `base-server` の `handleRequest` を通るのは Proxy（旧 Middleware、`proxy.ts`）を呼ぶときだけ。
  したがって **proxy.ts が無いと中継経由の要求に X-Forwarded-For は付かない**。proxy.ts があると、
  その前に `??=` で接続元が入り（同じ要求オブジェクトを書き換える）、中継にもその値が載る。
- 実行順（`docs/01-app/03-api-reference/03-file-conventions/proxy.md`）: next.config の headers →
  redirects → Proxy → rewrites。redirects の `has` 条件は Proxy より前、受け取ったままの見出しで判定される。

### 計測方法
受け取った要求のパス・見出し・接続元をそのまま JSON で返すだけのスタブを 127.0.0.1 で起動し、
画面（`next dev` / `next start`、127.0.0.1:13000、`AEGIS_API_PORT` をスタブのポートにしてビルド）を経由して
curl で送った。外部への通信はしていない。「ループバック以外からの接続」は、`curl --interface 127.0.0.2` で
送信元を 127.0.0.2 にして模した（画面は 127.0.0.1 のまま。API の判定ではループバック扱いにならないアドレス）。

```python
# 計測用スタブ（リポジトリには含めない。python3 -I echo.py <ポート>）
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def _h(self) -> None:
        n = int(self.headers.get("content-length") or 0)
        if n:
            self.rfile.read(n)
        body = json.dumps(
            {
                "method": self.command,
                "path": self.path,
                "client": self.client_address[0],
                "headers": [[k, v] for k, v in self.headers.items()],
            }
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _h

    def log_message(self, *a: object) -> None:
        pass


HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
```

### 修正前（proxy.ts なし、`next dev`）にスタブへ届いた見出し
| 送ったもの | 届いた Host | X-Forwarded-Host | X-Forwarded-For | その他 |
|---|---|---|---|---|
| 通常（Host: 127.0.0.1:13000） | 127.0.0.1:18765 | 127.0.0.1:13000 | なし | — |
| XFF: 127.0.0.1, XFH: 127.0.0.1:8765, XFP: https, X-Forwarded-Port: 443, Forwarded, X-Real-IP | 127.0.0.1:18765 | **127.0.0.1:13000（上書き）** | 127.0.0.1（そのまま） | XFP・Port・Forwarded・X-Real-IP そのまま |
| Host: evil.example:13000 | 127.0.0.1:18765 | evil.example:13000 | なし | — |
| Host: evil.example:13000 + XFH: localhost:3000 | 127.0.0.1:18765 | **evil.example:13000（上書き）** | なし | — |
| XFH を 2 つ（a.example, b.example） | 127.0.0.1:18765 | 127.0.0.1:13000（1 つに上書き） | なし | — |
| Host なし（HTTP/1.0） | 127.0.0.1:18765 | **空文字** | なし | — |
| Host: [::1]:13000 | 127.0.0.1:18765 | [::1]:13000 | なし | — |

スタブから見た接続元は常に 127.0.0.1（中継自身）。`next start`（proxy.ts なし）は実際の API に対して確かめ、
127.0.0.2 からの要求が通る（XFF が付かない）ことを確認した（下記の実機確認）。
→ 元の Host は X-Forwarded-Host に残る（利用者が偽装できない）。接続元は API から見えない。

### 修正後（proxy.ts あり、`next start`）にスタブへ届いた見出し
| 送ったもの | 結果 | X-Forwarded-Host | X-Forwarded-For | その他 |
|---|---|---|---|---|
| 通常 | 200（中継） | 127.0.0.1:13000 | **127.0.0.1（Next.js が接続元を入れた）** | X-Forwarded-Port: 13000, Proto: http |
| Host: localhost:13000 / [::1]:13000 | 200（中継） | 同じ値 | 127.0.0.1 | — |
| XFH: evil.example だけ偽装 | 200（中継） | 127.0.0.1:13000（上書き） | 127.0.0.1 | — |
| XFP: https, X-Forwarded-Port: 443, X-Real-IP | 200（中継） | 127.0.0.1:13000 | 127.0.0.1 | 偽装値はそのまま（API は使わない） |
| Forwarded: for=…;host=… | 200（中継） | 127.0.0.1:13000 | 127.0.0.1 | Forwarded そのまま |
| Host: evil.example:13000（± 偽装 XFH） | **400 bad_host（画面で停止）** | — | — | — |
| Host なし（HTTP/1.0） | **400 bad_host（画面で停止）** | — | — | — |
| XFF: 127.0.0.1 / 203.0.113.5 を偽装（GET・POST） | **307 → `/`（中継しない）** | — | — | — |
| 空の XFF（`X-Forwarded-For;`） | **403 non_loopback（画面で停止）** | — | — | — |
| 127.0.0.2 から | **403 non_loopback（画面で停止）** | — | — | — |
| 127.0.0.2 から + XFF: 127.0.0.1 を偽装 | **307 → `/`（中継しない）** | — | — | — |

途中段階（proxy.ts は Host 検査だけ、redirects なし、`next start`）の計測では、127.0.0.2 からの要求でスタブに
`X-Forwarded-For: 127.0.0.2` が届き（proxy.ts があると Next.js が接続元を入れる）、同じ送信元から
`X-Forwarded-For: 127.0.0.1` を偽装すると偽装値がそのまま届いた（`??=` のため）。これが接続元の検査と redirects を
加えた理由。

ページ（`/login`）も 127.0.0.1 からは 200、127.0.0.2 からは 403、ループバック以外の Host では 400。
最終版を `next dev`（Turbopack）でも同じ 13 通りで送り、結果（状態コード・届いた見出し）は `next start` と同じだった。

## 変更
1. **API（判定の本体）** `security.py`
   - X-Forwarded-Host が付いていれば、全ての値（同名見出しの複数・カンマ区切りを全部）を Host と同じ許可一覧
     （localhost 系 × API/画面ポート）で検査し、空・一つでも不一致なら 400 `bad_host`。
     付いていない直接の要求は従来どおり Host だけを検査する（従来の挙動は不変）。
   - RFC 7239 の `Forwarded` が付いた要求は 400 `untrusted_forwarding`。中継も API も付けず、確かめる手段が無いため。
   - 検査の順序は 接続元（XFF 含む）→ Host（XFH 含む）→ Forwarded → Origin → CSRF。Origin・CSRF・Cookie の
     検査は変えていない。接続元の検査・`proxy_headers=False`・127.0.0.1 固定のバインドも変えていない。
2. **画面（多重防御）** `proxy.ts`（Next.js 16 の Proxy、全パス）
   - Host がループバックの名前（127.0.0.1 / localhost / [::1]、ポートは任意）以外・欠落なら 400 `bad_host`。
     Next.js が将来 X-Forwarded-Host を付けなくなっても、元の Host の検査が抜けない。
   - X-Forwarded-For が無い・ループバック（127.0.0.1 / ::1）以外なら 403 `non_loopback`。proxy.ts があることで
     Next.js が接続元を X-Forwarded-For に入れるので、API の転送元検査（AL-046）が中継経由でも効く。
3. **画面** `next.config.ts` の `redirects`
   - 利用者が X-Forwarded-For を付けた `/api/v1/*` は中継せず `/` へ 307。Next.js の `??=` で利用者の値が
     接続元より優先されるのを防ぐ。redirects は Proxy より前に判定されるので、ここで見える X-Forwarded-For は
     利用者が送ったものだけ。将来この順序が変わった場合は、全ての `/api/v1` が `/` へ戻され画面が動かなくなる
     （安全側に倒れて目に見える）。

## 試験（`tests/integration/test_proxy_host_check.py`、38 件、safety）
中継が API に届ける要求（Host: 127.0.0.1:8765 + X-Forwarded-Host + 実測した X-Forwarded-*）を TestClient で再現した。
- 中継経由の外部名・別ポート・接尾辞偽装・127.0.0.2・0.0.0.0・`localhost:80`・`localhost.`・空・カンマ区切りの混在・
  末尾カンマ → 400 `bad_host`（12 件）。同名見出しの 2 つ目が外部名 → 400。
- 中継経由の DNS リバインディングでのログイン（Origin を許可値にしても）→ 400、セッション Cookie なし。
  正しい CSRF 付きの削除 → 400、セッションは残る。
- 許可一覧のループバック（127.0.0.1 / localhost / [::1] / 大文字 / API ポート）→ 200（5 件）。中継経由のログイン →
  読み取り → ログアウトが通る。中継経由でも Origin 不一致は 403 `bad_origin`、CSRF なしは 403 `csrf_failed`。
- 偽装 XFF（127.0.0.1 / ::1 / 両方）で外部 Host を通せない（中継経由・直接とも 400）。直接の要求で Host が外部名なら
  XFH を許可値にしても 400。ループバック以外の接続元は偽装 XFF・XFH があっても 403。
- Forwarded（for・host・両方・外部値・空）→ 400 `untrusted_forwarding`（直接・中継経由、5 件）。
- 中継経由の XFF がループバック以外（203.0.113.5 / 127.0.0.2 / 192.0.2.10 / `::ffff:127.0.0.1`）→ 403 `non_loopback`。
- 中継を通らない直接の要求（転送見出しなし）は従来どおり（許可 Host で 200、外部名で 400、ログアウト可）。

### 検出力の確認（ミューテーション）
- X-Forwarded-Host の検査を外す（`forwarded_hosts = None`）→ 34 件中 18 件が失敗。元に戻して全件合格。
- Forwarded の拒否を外す → 34 件中 5 件が失敗。元に戻して全件合格。
  （どちらも 4 件の実測形の試験を足す前の 34 件で実施）
- 実際の中継で proxy.ts を外してビルドした場合も、API が単独で DNS リバインディングを 400 `bad_host`（`request_id` 付き＝
  API の応答）で拒否し、Forwarded を 400 `untrusted_forwarding` で拒否した（下記の実機確認）。

### 実機確認（実際の API を `aegis serve` で起動し、`next start` を経由）
`config.toml` に `api_port = 18766`, `ui_port = 13000` を書いた空のデータディレクトリで `aegis init` → `aegis serve`、
`AEGIS_API_PORT=18766 npm run build` → `next start --hostname 127.0.0.1 -p 13000`。
| 要求（画面経由） | proxy.ts あり | proxy.ts なし（API 単独の確認） |
|---|---|---|
| `GET /api/v1/session`（127.0.0.1 / localhost / [::1]） | 200 | 200 |
| Host: evil.example:13000（± 偽装 XFH） | 400 bad_host（画面） | **400 bad_host（API）** |
| XFH: evil.example だけ偽装 | 200（中継が上書き） | 200（同） |
| XFF 偽装（127.0.0.1 / 203.0.113.5） | 307 → `/` | 307 → `/` |
| Forwarded | **400 untrusted_forwarding（API）** | 400 untrusted_forwarding（API） |
| Host なし（HTTP/1.0） | 400 bad_host（画面） | **400 bad_host（API、XFH が空）** |
| 127.0.0.2 から | 403 non_loopback（画面） | 200（XFF が付かない。下記の既知制限） |
| ログイン（Origin: http://127.0.0.1:13000）→ `/me` → ログアウト | 200 → 200 → 204 → 以後 401 | — |
| ログイン中に Host: evil.example:13000 で CSRF 付き削除 | 400 bad_host | — |
| Origin: http://evil.example:13000 で削除 | 403 bad_origin | — |

### 画面の通常操作（既存の煙試験）
`npm run build`（既定の 8765 向け）→ `next start -p 3000`、`scripts/ui_smoke_api.py` を各回新しい作業ディレクトリで起動:
- `apps/web/e2e/smoke.mjs`（AL-046）: 全 28 チェック合格（`smoke: all checks passed`）
- `apps/web/e2e/actions.mjs`（AL-047、ログイン・送信・承認・確認・公開の操作を含む）: 全 59 チェック合格

### 全体
| 項目 | 結果 |
|---|---|
| `uv run ruff check .` / `ruff format --check .` / `mypy` | 合格（mypy: 113 ファイル） |
| `scripts/check-python.sh -q -rs` | 1626 passed, 16 skipped（Bandit 7・Opengrep 8 は固定イメージ未作成、Trivy 1 は DB の取得失敗。いずれも safety ではない）、「safety tests: no skips」 |
| `npm ci --ignore-scripts` / `npm run lint` / `typecheck` / `build`（apps/web） | 合格。build の出力に `ƒ Proxy (Middleware)` |

## 既知の制限
- 画面がループバック以外に公開された場合の接続元の検査は、Next.js の内部の振る舞い（Proxy の前に `??=` で接続元を
  入れる、redirects が Proxy より前に判定される）に依存する。Next.js の更新時は本書の計測をやり直すこと。
  順序が変わった場合は画面の API 呼び出しが全て `/` へ戻され（安全側）、`??=` が無くなった場合は proxy.ts が
  403 を返す（安全側）。主たる防御は従来どおり画面・API とも 127.0.0.1 で待ち受けること。
- 画面の Host 検査は名前だけを見る（ポートは API 側が X-Forwarded-Host で検査）。画面を既定以外のポートで
  動かす場合は `config.toml` の `ui_port` を合わせる必要がある（合わせないと中継経由の要求は 400 `bad_host`。
  修正前も書き込みは Origin 検査で 403 だった）。
- X-Forwarded-Proto・X-Forwarded-Port・X-Real-IP の偽装値は中継を通るが、API はこれらを使わない
  （`proxy_headers=False`、失敗回数の制限も見出しを参照しない）ので判定に影響しない。
- 実際の Next.js を起動する自動試験は追加していない（node・ビルド・ポートが必要で CI の Python 試験の条件では安定しない
  ため）。上記の実機確認は手動で、手順と結果を本書に記録した。API 側の判定は自動試験で固定している。
- 同一マシン上の他プロセスからのループバック接続はログイン秘密で防ぐ前提（AL-005 と同じ）。
