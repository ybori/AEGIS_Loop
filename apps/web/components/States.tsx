"use client";
import type { ReactNode } from "react";

export function Loading() {
  return <p className="muted" role="status">読み込み中…</p>;
}
export function ErrorBox({ message }: { message: string }) {
  return (
    <div className="card" role="alert" style={{ borderColor: "var(--danger)", color: "var(--danger)" }}>
      うまく表示できませんでした: {message}
    </div>
  );
}
export function Empty({ children }: { children: ReactNode }) {
  return <p className="muted">{children}</p>;
}
