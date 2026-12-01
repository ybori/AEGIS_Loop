"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useViewer } from "@/lib/viewer";

const LINKS = [
  { href: "/", label: "今週のまとめ" },
  { href: "/projects", label: "プロジェクト" },
  { href: "/findings", label: "見つかった問題" },
  { href: "/repairs", label: "修正の確認" },
  { href: "/import", label: "外部の指摘を取り込む" },
  { href: "/audit", label: "記録・設定" },
];

export function Nav() {
  const path = usePathname();
  const { viewer, setViewer } = useViewer();
  return (
    <header style={{ display: "flex", flexWrap: "wrap", gap: 16, alignItems: "center", padding: "12px 32px", background: "var(--surface)", borderBottom: "1px solid var(--border)" }}>
      <strong style={{ fontSize: 16 }}>AEGIS Loop</strong>
      <nav style={{ display: "flex", gap: 4, flexWrap: "wrap", fontSize: 14 }}>
        {LINKS.map((l) => {
          const active = l.href === "/" ? path === "/" : path.startsWith(l.href);
          return (
            <Link key={l.href} href={l.href} aria-current={active ? "page" : undefined} style={{ padding: "10px 12px", borderRadius: 6, textDecoration: "none", background: active ? "var(--accent-weak)" : "transparent", color: active ? "var(--accent)" : "var(--muted)", fontWeight: active ? 600 : 400 }}>
              {l.label}
            </Link>
          );
        })}
      </nav>
      <div role="group" aria-label="表示の切り替え" style={{ marginLeft: "auto", display: "flex", gap: 4, padding: 3, background: "#f1f1ee", borderRadius: 999, fontSize: 13 }}>
        <span className="muted" style={{ padding: "0 8px" }}>表示</span>
        {(["operator", "reader"] as const).map((v) => (
          <button key={v} onClick={() => setViewer(v)} aria-pressed={viewer === v}
            style={{ minHeight: 34, padding: "0 14px", border: 0, borderRadius: 999, cursor: "pointer", fontWeight: viewer === v ? 600 : 400, background: viewer === v ? "#1b1d21" : "transparent", color: viewer === v ? "#fff" : "var(--muted)" }}>
            {v === "operator" ? "操作者" : "読者"}
          </button>
        ))}
      </div>
    </header>
  );
}
