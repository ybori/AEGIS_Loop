// 画面からの操作の煙試験（AL-047、開発専用）。合成データ入りの API（scripts/ui_smoke_api.py）と
// `next start` を 127.0.0.1 で起動した状態で実行し、本物のブラウザで次を確かめる。外部へは接続しない。
//   取り込み → 確認済みにする → 下書き → 送る内容と送信先の確認（チェックまで送れない）→ 送信
//   → AI の差分（文字として）→ 承認（チェックまで押せない）→ 隔離した環境で確かめる → 「確かめられなかった」
//   （AL-072: 取り込んだ外部の指摘は、同じプロセスで動く再現テストの結果だけでは「確かめた」にしない）
//   禁止パス（tests/）を変える差分は平易な理由で拒否される / 読者表示では操作が出ない / 禁止語なし
//   / 画面外への通信なし / 幅 390px で横スクロールなし
//
//   NODE_PATH=$(npm root -g) node e2e/actions.mjs <ログイン秘密のファイル> <保存先ディレクトリ>
//
// Playwright はリポジトリの依存に入れず、環境に入っているものを使う。
import { createRequire } from "node:module";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const BASE = "http://127.0.0.1:3000";
const [secretFile, outDir] = process.argv.slice(2);
if (!secretFile || !outDir) {
  console.error("usage: node e2e/actions.mjs <secret-file> <out-dir>");
  process.exit(2);
}
mkdirSync(outDir, { recursive: true });
const secret = readFileSync(secretFile, "utf-8").trim();
const FORBIDDEN = ["安全です", "問題ありません", "問題はありません", "完全に", "必ず", "絶対に", "100%", "危険はありません"];
const FAKE_SECRET = "SmokeFakeValue4711";
const FORBIDDEN_DIFF = [
  "diff --git a/tests/test_tasks.py b/tests/test_tasks.py",
  "--- a/tests/test_tasks.py",
  "+++ b/tests/test_tasks.py",
  "@@ -5,2 +5,2 @@",
  "     def test_ok(self):",
  "-        self.assertTrue(True)",
  "+        self.assertTrue(1)",
  "",
].join("\n");

const failures = [];
function check(cond, msg) {
  if (!cond) failures.push(msg);
  console.log(`${cond ? "ok  " : "FAIL"} ${msg}`);
}

const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 1, locale: "ja-JP" });
const page = await context.newPage();
const consoleErrors = [];
page.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
page.on("request", (r) => { if (!r.url().startsWith(BASE)) failures.push(`external request: ${r.url()}`); });
let dialogs = 0;
page.on("dialog", (d) => { dialogs += 1; d.dismiss(); });

async function shot(name) {
  const path = join(outDir, `${name}.png`);
  await page.screenshot({ path, fullPage: true });
  console.log(`screenshot ${path}`);
}
async function noForbidden(where) {
  const text = await page.locator("body").innerText();
  const found = FORBIDDEN.filter((t) => text.includes(t));
  check(found.length === 0, `${where}: no forbidden terms${found.length ? ` (${found.join(",")})` : ""}`);
}
async function noHorizontalScroll(where) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  check(!overflow, `${where}: no horizontal scroll at ${page.viewportSize().width}px`);
}

// ログイン
await page.goto(`${BASE}/login`);
await page.getByLabel("ログイン秘密").fill(secret);
await page.getByRole("button", { name: "ログイン" }).click();
await page.waitForURL(`${BASE}/`);

const projects = await page.evaluate(async () => (await (await fetch("/api/v1/projects")).json()).items);
const flow = projects.find((p) => p.name === "flow-app");
check(Boolean(flow), "flow-app project exists");

// 1. 外部の指摘を取り込む（SARIF）
await page.goto(`${BASE}/import`);
await page.getByLabel("プロジェクト").selectOption(flow.id);
await page.getByLabel(/取り込み元の名前/).fill("pentest-flow");
const sarif = {
  version: "2.1.0",
  runs: [{
    tool: { driver: { name: "pentest" } },
    results: [{ ruleId: "pt.cmd-injection", level: "error", message: { text: "command built from request input" }, locations: [{ physicalLocation: { artifactLocation: { uri: "app/tasks.py" }, region: { startLine: 2 } } }] }],
  }],
};
const sarifPath = join(outDir, "flow.sarif");
writeFileSync(sarifPath, JSON.stringify(sarif));
await page.getByLabel(/SARIF ファイル/).setInputFiles(sarifPath);
await page.getByRole("button", { name: "取り込む" }).click();
await page.getByRole("heading", { name: "1 件の指摘を取り込みました" }).waitFor();

// 2. 判断（許可された選択肢だけ・理由必須・リスク受容は期限必須）
async function openFinding() {
  await page.goto(`${BASE}/findings?project=${flow.id}`);
  await page.getByRole("button", { name: /外部: pentest-flow/ }).first().click();
  await page.getByRole("complementary", { name: "指摘の詳細" }).waitFor();
}
await openFinding();
const detail = page.getByRole("complementary", { name: "指摘の詳細" });
check(await detail.getByText("まだ判断していない").isVisible(), "finding: plain status shown");
for (const name of ["確認済みにする", "誤検出として閉じる", "リスクを受け入れる（期限必須）"]) {
  check(await detail.getByRole("radio", { name: new RegExp(name.replace(/[()（）]/g, ".")) }).count() === 1, `finding(new): option ${name}`);
}
const save = detail.getByRole("button", { name: "判断を保存" });
check(await save.isDisabled(), "decision: save disabled without reason");
await detail.getByRole("radio", { name: /リスクを受け入れる/ }).check();
await detail.getByLabel("理由（必須）").fill("合成データの確認");
check(await save.isDisabled(), "decision: accepted risk needs an expiry date");
await detail.getByRole("radio", { name: /確認済みにする/ }).check();
check(await save.isEnabled(), "decision: save enabled with reason");
await shot("01-finding-decision");
await save.click();
await detail.getByText("判断を保存しました: 本当の問題として確認済み").waitFor();
check(await detail.getByRole("radio", { name: /確認済みにする/ }).count() === 0, "decision: only allowed transitions after confirming");
check(await detail.getByRole("radio", { name: /誤検出として閉じる/ }).count() === 1, "decision: false positive still offered");

// 3. 下書き → 送る内容と送信先の確認 → 送信
async function draftAndSend(tag) {
  const sha = detail.getByLabel(/対象のコミット/).first();
  check((await sha.inputValue()) === flow.registered_commit_sha, `${tag}: base commit prefilled with registered commit`);
  await detail.getByLabel(/問題の箇所のコード/).fill(`run(bad())\npassword=${FAKE_SECRET}`);
  await detail.getByLabel(/何を直してほしいか/).fill("bad() の呼び出しを、入力を確かめる呼び出しに直してください。");
  await detail.getByRole("button", { name: "送る内容を確認する" }).click();
  const preview = detail.getByRole("region", { name: "送る内容" });
  await preview.waitFor();
  const previewText = await preview.innerText();
  check(previewText.includes("[REDACTED:") && !previewText.includes(FAKE_SECRET), `${tag}: preview is the redacted text`);
  const dest = detail.getByRole("group", { name: "送信先" });
  const destText = await dest.innerText();
  check(destText.includes("この端末の中で動くモデル") && destText.includes("127.0.0.1:9") && destText.includes("smoke-local-model") && destText.includes("local"), `${tag}: destination shown (provider/host/model/location)`);
  const send = detail.getByRole("button", { name: "この内容を送る" });
  check(await send.isDisabled(), `${tag}: send disabled until confirmed`);
  return send;
}
let send = await draftAndSend("flow");
await shot("02-send-preview-unchecked");
await detail.getByRole("checkbox", { name: "この内容をこの送信先に送ることを確認しました" }).check();
check(await send.isEnabled(), "flow: send enabled after checkbox");
await shot("03-send-preview-checked");
await send.click();

// 4. AI の差分（文字として）→ 承認（チェックまで押せない）
const proposal = detail.getByRole("region", { name: "AI の修正案の差分" });
await proposal.waitFor();
check((await proposal.innerText()).includes("+run(good())"), "flow: AI diff shown as text");
check(await detail.locator("script").count() === 0, "flow: no script elements inside the panel");
const diffArea = detail.getByLabel("承認する差分（git の形式）");
check((await diffArea.inputValue()).includes("+run(good())"), "flow: approve textarea prefilled with AI proposal");
const fullDiff = detail.getByRole("region", { name: "承認する差分の全行" });
check(await fullDiff.locator("tr").count() === 8, "flow: full diff shows every line (8 rows)");
check(await fullDiff.locator("tr.diff-add").count() === 1 && await fullDiff.locator("tr.diff-del").count() === 1, "flow: added/removed lines colored");
check(await fullDiff.locator("td.diff-no").first().innerText() === "1", "flow: line numbers shown");
const approve = detail.getByRole("button", { name: "この差分を承認する" });
check(await approve.isDisabled(), "flow: approve disabled until confirmed");
await shot("04-approve-unchecked");
const approveCheck = detail.getByRole("checkbox", { name: "差分の全行を読み、この変更を承認します" });
await approveCheck.check();
check(await approve.isEnabled(), "flow: approve enabled after checkbox");
await approve.click();
await detail.getByText("差分を承認しました。まだ取り込んではいません。").waitFor();
check(await detail.getByRole("button", { name: /公開|マージ|取り込む/ }).count() === 0, "flow: no publish/merge button");
check(await detail.getByText(/取り込み（ブランチの公開や PR）は、この画面からは行いません/).isVisible(), "flow: publish note shown");

// 5. 隔離した環境で確かめる
const verify = detail.getByRole("button", { name: "隔離した環境で確かめる" });
await verify.click();
await detail.getByRole("heading", { name: "確かめられませんでした" }).waitFor({ timeout: 120000 });
check(await detail.getByText("塞がったことを確かめました", { exact: false }).count() === 0, "flow: repro-only is not shown as verified");
check(await detail.getByText("再現テストの結果だけでは「確かめた」にしていません", { exact: false }).first().isVisible(), "flow: repro-only reason shown");
check(await detail.getByText(/再現テストの結果: 修正前 不合格 → 修正後 合格/).isVisible(), "flow: repro test result shown");
check(await detail.getByText("テストの結果について").isVisible(), "flow: test basis note shown");
await noForbidden("flow verified");
await shot("05-verified-repro-only-unknown");

// 6. 禁止パス（tests/）を変える差分は、平易な理由で拒否される
await openFinding();
send = await draftAndSend("forbidden");
await detail.getByRole("checkbox", { name: "この内容をこの送信先に送ることを確認しました" }).check();
await send.click();
await detail.getByRole("region", { name: "AI の修正案の差分" }).waitFor();
await detail.getByRole("checkbox", { name: "差分の全行を読み、この変更を承認します" }).check();
await detail.getByLabel("承認する差分（git の形式）").fill(FORBIDDEN_DIFF);
check(!(await detail.getByRole("checkbox", { name: "差分の全行を読み、この変更を承認します" }).isChecked()), "forbidden: editing the diff clears the confirmation");
check(await detail.getByRole("button", { name: "この差分を承認する" }).isDisabled(), "forbidden: approve disabled again after edit");
await detail.getByRole("checkbox", { name: "差分の全行を読み、この変更を承認します" }).check();
await detail.getByRole("button", { name: "この差分を承認する" }).click();
const alert = detail.getByRole("alert");
await alert.waitFor();
const alertText = await alert.innerText();
check(alertText.includes("変更してはいけないファイル") && alertText.includes("対象: tests/test_tasks.py") && alertText.includes("次にやること"), "forbidden: plain-language rejection with path and next step");
check(!alertText.includes("forbidden_path"), "forbidden: raw code not shown as the message");
await noForbidden("forbidden rejection");
await shot("06-approve-forbidden-rejected");

// 7. 修正の確認の画面（承認待ちの修正: 差分を貼って承認できる。公開ボタンなし）
await page.goto(`${BASE}/repairs?project=${flow.id}`);
await page.getByRole("button", { name: /まだ確かめていない/ }).first().click();
const panel = page.getByRole("complementary", { name: "確認の結果" });
await panel.getByRole("button", { name: "この差分を承認する" }).waitFor();
check(await panel.getByRole("button", { name: "この差分を承認する" }).isDisabled(), "repairs: approve disabled before input");
check(await page.getByRole("button", { name: /公開|マージ/ }).count() === 0, "repairs: no publish/merge button");
await shot("07-repairs-awaiting-approval");

// 8. 読者表示では操作が出ない
await page.getByRole("button", { name: "読者" }).click();
check(await panel.getByRole("button", { name: "この差分を承認する" }).count() === 0, "reader: no approve control on repairs");
check(await panel.getByRole("checkbox").count() === 0, "reader: no checkbox on repairs");
check(await panel.getByText("操作者に、この修正を確かめるよう依頼してください。").isVisible(), "reader: request text on repairs");
await shot("08-reader-repairs");
// 表示の切り替えは画面の中だけで持つため、開き直したら読者表示に切り替え直す
await page.goto(`${BASE}/findings?project=${flow.id}`);
await page.getByRole("button", { name: "読者" }).click();
await page.getByRole("button", { name: /外部: pentest-flow/ }).first().click();
const readerDetail = page.getByRole("complementary", { name: "指摘の詳細" });
await readerDetail.getByText("操作者に依頼すること").waitFor();
for (const name of ["判断を保存", "送る内容を確認する", "この内容を送る", "この差分を承認する", "隔離した環境で確かめる"]) {
  check(await page.getByRole("button", { name }).count() === 0, `reader: no "${name}" button on findings`);
}
check(await readerDetail.locator("input, textarea").count() === 0, "reader: no inputs on findings");
await noForbidden("reader findings");
await shot("09-reader-findings");
await page.getByRole("button", { name: "操作者" }).click();

// 9. 狭い画面（390px）: 差分の表示と送信の確認で横スクロールが出ない
await page.setViewportSize({ width: 390, height: 844 });
await openFinding();
await noHorizontalScroll("mobile findings detail");
send = await draftAndSend("mobile");
await noHorizontalScroll("mobile send preview");
await shot("10-mobile-send-preview");
await detail.getByRole("checkbox", { name: "この内容をこの送信先に送ることを確認しました" }).check();
await send.click();
await detail.getByRole("region", { name: "承認する差分の全行" }).waitFor();
await noHorizontalScroll("mobile approve diff");
await shot("11-mobile-approve-diff");
await page.goto(`${BASE}/repairs?project=${flow.id}`);
await page.getByRole("button", { name: /確かめられなかった/ }).first().click();
await page.getByRole("heading", { name: "確かめられませんでした" }).waitFor();
await noHorizontalScroll("mobile repairs result");
await shot("12-mobile-repairs-result");

check(dialogs === 0, "no browser dialogs");
// 想定どおりの応答: 未確認の修正の確認結果（404）、拒否した承認（422）
const unexpected = consoleErrors.filter((e) => !/status of (404|422)/.test(e));
check(unexpected.length === 0, `no unexpected console errors (${consoleErrors.join(" | ")})`);
await browser.close();
if (failures.length) {
  console.error("FAILED:\n" + failures.join("\n"));
  process.exit(1);
}
console.log("actions: all checks passed");
