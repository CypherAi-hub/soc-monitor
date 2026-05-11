// Capture portfolio screenshots via Playwright.
//
// Usage:
//   npm run dev                        # in another terminal
//   npx tsx scripts/capture-screenshots.ts
//
// Writes 6+ PNGs into docs/img/. Each capture pre-arranges UI state so the
// screenshot tells a story — filter typed, packet selected, drawer open.

import { chromium, type Page } from "@playwright/test";
import { mkdirSync, existsSync } from "node:fs";
import { join } from "node:path";

const BASE_URL = process.env.SOC_BASE_URL ?? "http://localhost:5173";
const OUT_DIR = join(process.cwd(), "docs", "img");
const VIEWPORT = { width: 1440, height: 900 };
const DEMO_SEED = 1337;

async function gotoAndSettle(page: Page, path: string): Promise<void> {
  await page.goto(BASE_URL + path, { waitUntil: "networkidle" });
  // Settle for fonts + charts.
  await page.waitForTimeout(600);
}

async function shot(page: Page, file: string): Promise<void> {
  const outPath = join(OUT_DIR, file);
  await page.screenshot({ path: outPath, fullPage: false });
  console.log(`  wrote ${outPath}`);
}

async function seedDemoState(page: Page): Promise<void> {
  await page.addInitScript((seed) => {
    window.localStorage.setItem("soc-monitor:seed:v1", String(seed));
    window.localStorage.removeItem("soc-monitor:alert-status:v1");
    window.localStorage.removeItem("soc-monitor:imported-packets:v1");
    window.localStorage.removeItem("soc-monitor:imported-events:v1");
    window.localStorage.removeItem("soc-monitor:notes:v1");
  }, DEMO_SEED);
}

async function main(): Promise<void> {
  if (!existsSync(OUT_DIR)) mkdirSync(OUT_DIR, { recursive: true });

  const browser = await chromium.launch();
  const context = await browser.newContext({
    viewport: VIEWPORT,
    deviceScaleFactor: 2, // crisp screenshots for the portfolio
    colorScheme: "dark",
  });
  const page = await context.newPage();
  await seedDemoState(page);

  console.log("→ 01-dashboard.png");
  await gotoAndSettle(page, "/");
  await shot(page, "01-dashboard.png");

  console.log("→ 02-packet-explorer.png");
  await gotoAndSettle(page, "/packets");
  // Pre-fill the filter and apply it. Use the labelled input and the Apply
  // button. Then click the first packet row so detail panes render.
  const filterInput = page.getByLabel(/display filter/i);
  await filterInput.fill("protocol == DNS and risk >= 70");
  await page.getByRole("button", { name: /^apply$/i }).click();
  await page.waitForTimeout(300);
  const firstRow = page.getByRole("row").nth(0);
  if (await firstRow.isVisible()) await firstRow.click();
  await page.waitForTimeout(400);
  await shot(page, "02-packet-explorer.png");

  console.log("→ 03-follow-stream.png");
  // Find a suspicious flow to navigate to. Easiest: visit /flows, click the
  // first suspicious-flow row.
  await gotoAndSettle(page, "/flows");
  const flowLink = page.locator('a[href^="/flows/"]').first();
  await flowLink.click();
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(500);
  // Scroll down so the Follow Stream transcript is centered.
  await page.evaluate(() => {
    const heading = Array.from(document.querySelectorAll("h2, h3")).find((el) =>
      /follow stream/i.test(el.textContent ?? "")
    );
    if (heading) heading.scrollIntoView({ behavior: "instant", block: "start" });
  });
  await page.waitForTimeout(400);
  await shot(page, "03-follow-stream.png");

  console.log("→ 04-mitre-attack.png");
  await gotoAndSettle(page, "/rules");
  await shot(page, "04-mitre-attack.png");

  console.log("→ 05-alert-detail.png");
  await gotoAndSettle(page, "/alerts");
  // Open the first alert row's detail drawer.
  const firstAlertTitleBtn = page
    .getByRole("button")
    .filter({ hasText: /Port Scan|Brute Force|Malware Callback|Suspicious DNS|Data Transfer|Blocked|Protocol/i })
    .first();
  await firstAlertTitleBtn.click();
  await page.waitForTimeout(500);
  await shot(page, "05-alert-detail.png");
  // Close the drawer for the next capture.
  await page.keyboard.press("Escape");
  await page.waitForTimeout(200);

  console.log("→ 06-ingest.png");
  await gotoAndSettle(page, "/ingest");
  // Click the "Load Suricata sample" button so the textarea is populated.
  const suricataBtn = page.getByRole("button", { name: /load suricata sample/i });
  if (await suricataBtn.isVisible()) {
    await suricataBtn.click();
    await page.waitForTimeout(200);
  }
  await shot(page, "06-ingest.png");

  console.log("→ 07-replay.png");
  // Bonus: replay-mode bar visible.
  await gotoAndSettle(page, "/");
  const replayBtn = page.getByRole("button", { name: /enter replay mode/i });
  if (await replayBtn.isVisible()) {
    await replayBtn.click();
    await page.waitForTimeout(500);
  }
  await shot(page, "07-replay.png");

  await browser.close();
  console.log("done");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
