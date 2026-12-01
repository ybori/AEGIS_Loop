"use client";
// 表示モード（操作者 / 読者）。読者表示では操作ボタンを「依頼」に変える（操作を起動しない）。
import { createContext, useContext, useState, type ReactNode } from "react";

export type Viewer = "operator" | "reader";
const ViewerContext = createContext<{ viewer: Viewer; setViewer: (v: Viewer) => void }>({
  viewer: "operator",
  setViewer: () => {},
});

export function ViewerProvider({ children }: { children: ReactNode }) {
  const [viewer, setViewer] = useState<Viewer>("operator");
  return <ViewerContext.Provider value={{ viewer, setViewer }}>{children}</ViewerContext.Provider>;
}

export function useViewer() {
  return useContext(ViewerContext);
}
