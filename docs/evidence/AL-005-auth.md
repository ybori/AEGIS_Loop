# AL-005 ローカル認証と API 保護の記録

- 実施日: 2026-11-30 / 環境: linux/amd64, Python 3.13.18, FastAPI 0.165.x, uvicorn 0.55.x
- 実装: `apps/api/src/aegis_api/`（settings, auth, security, deps, errors, routes/session, routes/me, main, cli）、マイグレーション 0002

## 方式
| 項目 | 実装 |
|---|---|
| バインド | `aegis serve` は 127.0.0.1 固定（変更オプションなし、proxy_headers 無効） |
| 接続元 | ループバック以外は 403 `non_loopback`（多重防御） |
| Host | localhost 系 × API/UI ポートのみ。それ以外は 400 `bad_host`（DNS リバインディング対策） |
| Origin | 変更操作は許可 Origin 必須。欠落・不一致は 403 `bad_origin`（ログインも対象） |
| ログイン | `aegis init` で 32 バイトの秘密を生成し一度だけ表示。DB には scrypt(n=2^14) ハッシュのみ |
| セッション | Cookie `aegis_session`（HttpOnly, SameSite=Strict）。DB にはトークンの SHA-256 のみ。期限 12 時間 |
| CSRF | Cookie `aegis_csrf` とヘッダー `X-CSRF-Token` の一致、かつセッションに紐付くハッシュと一致 |
| 失敗制限 | 5 分間に 10 回失敗で 429 |
| エラー | `{code,message,request_id}`。入力値・スタックを返さない。OpenAPI/ドキュメント UI 無効 |
| 監査 | ログイン成功/失敗/制限、ログアウトを記録（秘密値は記録しない） |
| ファイル | データディレクトリ 0700、DB・設定 0600、プロセス umask 077 |

## 試験（tests/integration/test_api_auth.py、全件 safety）
28 件 PASS。未認証の読み取り、Cookie 属性、誤った秘密（DB/WAL に入力値・秘密が無いこと）、Origin 欠落/不一致、CSRF 欠落/偽造/他セッションのトークン、Origin 不一致＋正しい CSRF、ログアウト後の Cookie 再利用、期限切れ、Host 偽装 4 種、非ループバック接続元、失敗制限と解除、検証エラーで入力を返さない、ログに秘密なし、セキュリティヘッダー、ドキュメント非公開、秘密の再発行で全セッション失効、未マイグレーション DB で起動拒否、serve のバインド先。

### テストの検出力確認（ミューテーション）
- `csrf_matches` を常に True にすると CSRF 系 3 件が失敗 → 元に戻して全件 PASS
- Origin 検査を無効化すると 5 件が失敗 → 元に戻して全件 PASS

### 実機確認（aegis init → serve → curl）
- `Uvicorn running on http://127.0.0.1:8765`
- 未認証 `GET /api/v1/me` → 401 `unauthenticated`
- Origin なしログイン → 403 `bad_origin`、Origin ありログイン → 200
- Cookie 付き `GET /api/v1/me` → 200、`Host: evil.example` → 400 `bad_host`
- サーバーログに秘密の文字列は 0 件

全体: `scripts/check-python.sh` 141 passed、safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- 単一利用者。読者用アカウントは MVP 外（01 §3）。
- HTTP（平文）でのローカル通信。Cookie の Secure 属性は付けていない（localhost のため）。
- 失敗制限はプロセス内メモリで、再起動でリセットされる。
- 同一マシン上の他プロセス・他ユーザーからのループバック接続は、ログイン秘密で防ぐ前提（OS ユーザー分離は別途）。
