import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";
import { ViewerProvider } from "@/lib/viewer";
import { Nav } from "@/components/Nav";

export const metadata: Metadata = {
  title: "AEGIS Loop",
  description: "ローカル検査・修正レビュー管理画面",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="ja">
      <body>
        <ViewerProvider>
          <Nav />
          {children}
        </ViewerProvider>
      </body>
    </html>
  );
}
