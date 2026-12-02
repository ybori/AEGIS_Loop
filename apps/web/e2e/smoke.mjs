// 画面の煙試験（AL-046、開発専用）。合成データ入りの API（scripts/ui_smoke_api.py）と
// `next start` を 127.0.0.1 で起動した状態で実行し、/repairs・/import・/findings を開いて
// 文言・区別・禁止語を確かめ、スクリーンショットを保存する。外部へは接続しない。
//
//   NODE_PATH=$(npm root -g) node e2e/smoke.mjs <ログイン秘密のファイル> <保存先ディレクトリ>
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
  console.error("usage: node e2e/smoke.mjs <secret-file> <out-dir>");
  process.exit(2);
}
mkdirSync(outDir, { recursive: true });
const secret = readFileSync(secretFile, "utf-8").trim();
const FORBIDDEN = ["安全です", "問題ありません", "問題はありません", "完全に", "必ず", "絶対に", "100%", "危険はありません"];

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

async function shot(name) {
  const path = join(outDir, `${name}.png`);
  await page.screenshot({ path, fullPage: true });
  console.log(`screenshot ${path}`);
}
async function noForbidden(where) {
  const text = await page.locator("body").innerText();
  for (const t of FORBIDDEN) check(!text.includes(t), `${where}: no forbidden term ${t}`);
}

// ログイン
await page.goto(`${BASE}/login`);
await page.getByLabel("ログイン秘密").fill(secret);
await page.getByRole("button", { name: "ログイン" }).click();
await page.waitForURL(`${BASE}/`);

const projects = await page.evaluate(async () => (await (await fetch("/api/v1/projects")).json()).items);
const shop = projects.find((p) => p.name === "shop-app");
const billing = projects.find((p) => p.name === "billing-app");
check(shop && billing, "seeded projects exist");

// 修正の一覧と結果（shop-app: 塞がった / 塞がっていない / 未確認）
await page.goto(`${BASE}/repairs?project=${shop.id}`);
await page.getByRole("heading", { name: "修正の確認" }).waitFor();
await page.getByText("塞がったことを確認").first().waitFor();
await shot("repairs-list");
check(await page.getByRole("link", { name: "修正の確認" }).getAttribute("aria-current") === "page", "nav marks current page");

await page.getByRole("button", { name: /塞がったことを確認/ }).first().click();
await page.getByRole("heading", { name: /指摘された穴が塞がったことを確かめました/ }).waitFor();
check(await page.locator("details").first().evaluate((d) => !d.open), "details collapsed by default");
check(await page.getByText("システムがやったこと").isVisible(), "pass: shows what the system did");
// AL-072: テストの結果は同じプロセスで動くテストの報告であることを注記する
check(await page.getByText("テストの結果について").isVisible(), "pass: test basis note shown");
await noForbidden("repairs pass");
await shot("repairs-pass");

await page.getByRole("button", { name: /塞がっていない/ }).first().click();
await page.getByRole("heading", { name: "この修正では、穴が塞がっていません" }).waitFor();
check(await page.getByRole("listitem").filter({ hasText: "修正後のコピーでも、対象の指摘がまだ見つかりました。" }).isVisible(), "fail: reason text visible");
await shot("repairs-fail");

await page.getByRole("button", { name: /まだ確かめていない/ }).first().click();
await page.getByRole("heading", { name: "この修正は、まだ確かめていません" }).waitFor();
await shot("repairs-not-verified");

// billing-app: 外部の指摘・再現テスト・確かめられなかった
// AL-072 / ADR-026 Q2: 再現テストだけが根拠の確認（従来の「再現テストで塞がった」）も「確かめられなかった」
await page.goto(`${BASE}/repairs?project=${billing.id}`);
await page.getByRole("button", { name: /確かめられなかった/ }).first().click();
const unknownHead = page.getByRole("heading", { name: "確かめられませんでした" });
await unknownHead.waitFor();
const panel = page.getByRole("complementary", { name: "確認の結果" });
const panelText = await panel.innerText();
check(!panelText.includes("塞がったことを確かめました"), "unknown: no success wording");
check(await panel.locator(".result-unknown").count() === 1 && await panel.locator(".result-pass").count() === 0, "unknown: distinct styling");
check(panelText.includes("外部: pentest-2026"), "unknown: external source shown");
await panel.locator("summary").click();
await shot("repairs-unknown-details-open");

const unknownButtons = page.getByRole("button", { name: /確かめられなかった/ });
check(await unknownButtons.count() === 2, "billing: both repairs are unknown");
check(await page.getByRole("button", { name: /塞がったことを確認/ }).count() === 0, "billing: repro tests alone do not verify");
const REPRO_ONLY = "再現テストの結果だけでは「確かめた」にしていません";
let sawReproOnly = false;
for (let i = 0; i < 2 && !sawReproOnly; i++) {
  await unknownButtons.nth(i).click();
  try {
    await panel.getByText(REPRO_ONLY, { exact: false }).first().waitFor({ timeout: 5000 });
    sawReproOnly = true;
  } catch {
    continue;
  }
  check(await panel.getByText("再現テストの結果").first().isVisible(), "repro-only: repro test result shown");
  check(await panel.getByText("テストの結果について").isVisible(), "repro-only: test basis note shown");
  await noForbidden("repairs repro-only");
  await shot("repairs-repro-only-unknown");
}
check(sawReproOnly, "billing: repro-only reason shown");

// 指摘一覧の出どころ
await page.goto(`${BASE}/findings?project=${shop.id}`);
await page.getByText("外部: review-team").first().waitFor();
check(await page.getByText("AEGIS の検査").count() >= 1, "findings: aegis badge");
await shot("findings-source");

// 取り込み画面
await page.goto(`${BASE}/import`);
await page.getByRole("heading", { name: "外部の指摘を取り込む" }).waitFor();
await shot("import-empty");
await page.getByLabel("プロジェクト").selectOption(shop.id);
await page.getByLabel(/取り込み元の名前/).fill("smoke-tool");
const bad = join(outDir, "not-json.sarif");
writeFileSync(bad, "{ not json");
await page.getByLabel(/SARIF ファイル/).setInputFiles(bad);
await page.getByRole("button", { name: "取り込む" }).click();
await page.getByText("JSON として読めませんでした").waitFor();
await shot("import-error");

const sarif = {
  version: "2.1.0",
  runs: [{
    tool: { driver: { name: "smoke" } },
    results: [
      { ruleId: "smoke.a", level: "warning", message: { text: `smoke finding ${Date.now()}` }, locations: [{ physicalLocation: { artifactLocation: { uri: "app/tasks.py" }, region: { startLine: 2 } } }] },
      { ruleId: "smoke.b", level: "error", message: { text: "missing file" }, locations: [{ physicalLocation: { artifactLocation: { uri: "app/missing.py" }, region: { startLine: 1 } } }] },
    ],
  }],
};
const good = join(outDir, "smoke.sarif");
writeFileSync(good, JSON.stringify(sarif));
await page.getByLabel(/SARIF ファイル/).setInputFiles(good);
await page.getByRole("button", { name: "取り込む" }).click();
await page.getByRole("heading", { name: "1 件の指摘を取り込みました" }).waitFor();
check(await page.getByText("そのコミットに無いファイルを指していた: 1 件").isVisible(), "import: dropped reason shown");
await noForbidden("import result");
await shot("import-result");

// 同じファイルをもう一度 → 平易なエラー
await page.getByRole("button", { name: "取り込む" }).click();
await page.getByText("すでに取り込まれています").waitFor();

// 狭い画面
await page.setViewportSize({ width: 390, height: 844 });
await page.goto(`${BASE}/repairs?project=${billing.id}`);
await page.getByRole("button", { name: /確かめられなかった/ }).first().click();
await page.getByRole("heading", { name: "確かめられませんでした" }).waitFor();
const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
check(!overflow, "mobile: no horizontal scroll");
await shot("repairs-unknown-mobile");

// 未確認の修正の確認結果（404）と、2 回目の取り込み（409）は想定どおりの応答
const unexpected = consoleErrors.filter((e) => !/status of (404|409)/.test(e));
check(unexpected.length === 0, `no console errors (${consoleErrors.join(" | ")})`);
await browser.close();
if (failures.length) {
  console.error("FAILED:\n" + failures.join("\n"));
  process.exit(1);
}
console.log("smoke: all checks passed");
