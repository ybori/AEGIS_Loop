import { NextResponse, type NextRequest } from "next/server";

// 画面側の入口の検査（AL-060。DNS リバインディング対策と、接続元の検査の多重防御）。
// 画面は 127.0.0.1 で待ち受け、利用者はループバックの名前で開く（02-design §10）。本来の判定は API 側
// （X-Forwarded-Host を API・画面のポートを含む許可一覧で、X-Forwarded-For をループバックで検査）で、
// ここは Next.js の中継の振る舞いが将来変わっても検査が抜けないようにするための層。
//
// - Host: ループバックの名前以外なら、ページも /api/v1 の中継も行わずに 400。ポートは API 側が検査する。
// - X-Forwarded-For: Next.js は Proxy の前に、この見出しが無い要求にだけ接続元のアドレスを入れる
//   （16.4.6 で実測）。/api/v1 では利用者が送った値は next.config.ts の redirects で締め出してあるので、
//   ここで見える値は Next.js が入れた接続元。無い・ループバック以外なら 403（判定できない要求は通さない）。
const LOOPBACK_NAMES = new Set(["127.0.0.1", "localhost", "[::1]"]);
const LOOPBACK_ADDRS = new Set(["127.0.0.1", "::1"]);
const HOST_RE = /^(\[::1\]|[a-z0-9.-]+)(?::[0-9]{1,5})?$/;

function isLoopbackHost(host: string | null): boolean {
  if (!host) return false;
  const m = HOST_RE.exec(host.toLowerCase());
  return m !== null && m[1] !== undefined && LOOPBACK_NAMES.has(m[1]);
}

function isLoopbackClient(forwardedFor: string | null): boolean {
  if (!forwardedFor) return false;
  const parts = forwardedFor.split(",").map((p) => p.trim());
  return parts.length > 0 && parts.every((p) => LOOPBACK_ADDRS.has(p));
}

function reject(status: number, code: string, message: string) {
  return NextResponse.json({ code, message }, { status, headers: { "Cache-Control": "no-store" } });
}

export function proxy(request: NextRequest) {
  if (!isLoopbackHost(request.headers.get("host"))) {
    return reject(400, "bad_host", "unexpected host header");
  }
  if (!isLoopbackClient(request.headers.get("x-forwarded-for"))) {
    return reject(403, "non_loopback", "local access only");
  }
  return NextResponse.next();
}
