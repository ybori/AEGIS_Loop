import type { NextConfig } from "next";

// 管理画面は localhost 限定（02-design §10）。外部リソースを読み込まない。
const securityHeaders = [
  {
    key: "Content-Security-Policy",
    value:
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "no-referrer" },
  { key: "X-Frame-Options", value: "DENY" },
];

// 画面と API を同じオリジン（127.0.0.1:3000）に見せるため、/api/v1 をループバックの API へ転送する（AL-046）。
// CSP の connect-src 'self' と SameSite=Strict の Cookie を保ったまま API を呼べる。転送先はループバック固定で、
// ポートだけを数字で上書きできる（AEGIS_API_PORT）。API 側の接続元・Host・Origin・CSRF の検査はそのまま効く。
// 中継は Host を転送先に書き換え、元の Host を X-Forwarded-Host に入れる（利用者の値は上書き）。API は
// X-Forwarded-Host も Host と同じ許可一覧で検査する（AL-060）。画面側でも proxy.ts で Host を検査する。
const apiPortEnv = process.env.AEGIS_API_PORT ?? "";
const API_PORT = /^[0-9]{2,5}$/.test(apiPortEnv) ? apiPortEnv : "8765";

const nextConfig: NextConfig = {
  poweredByHeader: false,
  // 「隔離した環境で確かめる」（verify-run）は数十秒以上かかることがある。転送の既定の待ち時間（30 秒）で
  // 画面側だけが先に切れないよう、10 分まで待つ（AL-047）。API 側の処理時間の上限は変えていない。
  experimental: { proxyTimeout: 600_000 },
  // AL-060: 利用者が送った X-Forwarded-For が付いた /api/v1 への要求は、API へ中継せずに "/" へ戻す。
  // Next.js は Proxy（proxy.ts）を動かす前に、X-Forwarded-For が無い要求にだけ接続元のアドレスを入れる
  // （既にあれば上書きしない。16.4.6 で実測）。ここで利用者の値を締め出すことで、API に届く
  // X-Forwarded-For は Next.js が入れた本当の接続元だけになり、API の転送元検査（AL-046）が効く。
  // redirects は Proxy より前に、受け取ったままのヘッダーで判定される。
  async redirects() {
    return [
      {
        source: "/api/v1/:path*",
        has: [{ type: "header", key: "x-forwarded-for" }],
        destination: "/",
        permanent: false,
      },
    ];
  },
  async rewrites() {
    return [{ source: "/api/v1/:path*", destination: `http://127.0.0.1:${API_PORT}/api/v1/:path*` }];
  },
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
