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
const apiPortEnv = process.env.AEGIS_API_PORT ?? "";
const API_PORT = /^[0-9]{2,5}$/.test(apiPortEnv) ? apiPortEnv : "8765";

const nextConfig: NextConfig = {
  poweredByHeader: false,
  // 「隔離した環境で確かめる」（verify-run）は数十秒以上かかることがある。転送の既定の待ち時間（30 秒）で
  // 画面側だけが先に切れないよう、10 分まで待つ（AL-047）。API 側の処理時間の上限は変えていない。
  experimental: { proxyTimeout: 600_000 },
  async rewrites() {
    return [{ source: "/api/v1/:path*", destination: `http://127.0.0.1:${API_PORT}/api/v1/:path*` }];
  },
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
