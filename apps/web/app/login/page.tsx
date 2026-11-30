"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import { api, ApiError } from "@/lib/api";

export default function Login() {
  const router = useRouter();
  const [secret, setSecret] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/api/v1/session", { secret });
      router.push("/");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "ログインできませんでした");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="wrap" style={{ maxWidth: 440 }}>
      <h1 style={{ fontSize: 22 }}>ログイン</h1>
      <p className="muted">`aegis init` で表示されたログイン秘密を入力してください。</p>
      <form onSubmit={submit} className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          ログイン秘密
          <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="current-password" />
        </label>
        {error && <p role="alert" style={{ color: "var(--danger)", margin: 0 }}>{error}</p>}
        <button className="btn" disabled={busy || !secret}>{busy ? "確認中…" : "ログイン"}</button>
      </form>
    </main>
  );
}
