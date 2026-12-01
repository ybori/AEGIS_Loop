"use client";
// 差分を「文字として」全行表示する（AL-047）。HTML として解釈しない・実行しない。
// React のテキストとして描画するだけで、dangerouslySetInnerHTML は使わない。
// 行番号・追加（+）と削除（-）の色分け・空白をそのまま保つ。長い行は枠の中だけで横に動かす。

export interface DiffStats {
  lines: number;
  added: number;
  removed: number;
  files: string[];
}

export function diffStats(text: string): DiffStats {
  const lines = text.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  let added = 0;
  let removed = 0;
  const files: string[] = [];
  for (const l of lines) {
    const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(l);
    if (m && m[2]) files.push(m[2]);
    else if (l.startsWith("+") && !l.startsWith("+++")) added += 1;
    else if (l.startsWith("-") && !l.startsWith("---")) removed += 1;
  }
  return { lines: text === "" ? 0 : lines.length, added, removed, files };
}

function kind(line: string): "add" | "del" | "hunk" | "meta" | "ctx" {
  if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff --git") || line.startsWith("index ")) return "meta";
  if (line.startsWith("@@")) return "hunk";
  if (line.startsWith("+")) return "add";
  if (line.startsWith("-")) return "del";
  return "ctx";
}

const KIND_LABEL: Record<string, string> = { add: "追加", del: "削除", hunk: "", meta: "", ctx: "" };

export function DiffView({ text, label }: { text: string; label: string }) {
  const lines = text.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  if (text === "") return <p className="hint">（差分はまだありません）</p>;
  return (
    <div className="diff" role="region" aria-label={label} tabIndex={0}>
      <table>
        <tbody>
          {lines.map((l, i) => {
            const k = kind(l);
            return (
              <tr key={i} className={`diff-${k}`}>
                <td className="diff-no" aria-hidden="true">{i + 1}</td>
                <td className="diff-text">
                  {KIND_LABEL[k] && <span className="visually-hidden">{KIND_LABEL[k]}: </span>}
                  {l === "" ? " " : l}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
