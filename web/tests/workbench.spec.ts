import { expect, test } from "@playwright/test";

test("dark controls, connection, pagination and question submission", async ({ page, baseURL }) => {
  const findings = Array.from({ length: 51 }, (_, i) => ({
    category: "lint", severity: "low", file: "app.py", line_start: i + 1, line_end: i + 1,
    evidence_snippet: "pass", explanation: "Example",
  }));
  findings.push({...findings[0], file:"tests/test_demo.py", category:"security"});
  findings[0] = {...findings[0], file:"tests/secret.py", category:"secret", severity:"high"};
  const telemetry = { latency_ms: 1, llm_calls: 0, cache_hit: false };
  await page.route("https://fonts.**/*", route => route.abort());
  await page.route("**/v1/sessions", route => route.fulfill({ json: { sessions: [] } }));
  await page.route("**/v1/repos/ingest", route => route.fulfill({ json: {
    repo_id: "fixture", commit_sha: "0123456789", file_count: 1, languages: ["python"],
    static_findings: findings, scanners_ran: [], scanners_skipped: [], telemetry,
  }}));
  const sent: Record<string, unknown>[] = [];
  await page.route("**/v1/agent/ask", route => {
    sent.push(route.request().postDataJSON());
    if (sent.length === 1) return route.fulfill({ status: 503, json: { detail: "busy" } });
    return route.fulfill({ contentType: "text/event-stream",
      body: "event: result\ndata: " + JSON.stringify({answer: "**Received**\n\n<img src=x onerror=alert(1)>", findings: [findings[1]], telemetry}) + "\n\n" });
  });
  await page.goto("/");
  await page.getByText("Dark", {exact:true}).click();
  const url = page.getByLabel("Public GitHub repository URL");
  await url.fill("https://github.com/example/demo");
  await expect(url).toHaveCSS("color", "rgb(241, 238, 231)");
  expect(await url.evaluate(el => getComputedStyle(el,"::placeholder").color)).toBe("rgb(183, 181, 170)");
  await page.getByText("API connection").click();
  await expect(page.getByLabel("Backend API address")).toHaveValue(baseURL!);
  for (const field of await page.locator(".connection-panel input:not([type=checkbox]), .connection-panel select").all()) {
    await expect(field).toHaveCSS("color", "rgb(241, 238, 231)");
    await expect(field).toHaveCSS("-webkit-text-fill-color", "rgb(241, 238, 231)");
  }
  await page.getByLabel("Service API key").fill("synthetic");
  await page.getByText("Check connection").click();
  await expect(page.getByText(/Service key accepted/)).toBeVisible();
  await page.getByText("API connection").click();
  await page.getByText("Analyze \u2192").click();
  await expect(page.locator("article")).toHaveCount(25);
  await expect(page.getByText("51 of 51")).toHaveCount(0);
  await expect(page.getByText("25 of 51")).toBeVisible();
  await expect(page.getByText(/secret.*test/i).first()).toBeVisible();
  await page.getByLabel("Show tests").check();
  await expect(page.getByText("25 of 52")).toBeVisible();
  await page.getByLabel("Show tests").uncheck();
  await page.getByText("Show more").click();
  await expect(page.locator("article")).toHaveCount(50);
  await page.getByLabel("Filter by severity").selectOption("low");
  await expect(page.locator("article")).toHaveCount(25);
  const box = page.getByLabel("Ask about this repository");
  await expect(box).toHaveCSS("color", "rgb(241, 238, 231)");
  await box.fill("Explain");
  await box.press("Shift+Enter");
  await expect(box).toHaveValue("Explain\n");
  await box.press("Enter");
  await expect(box).toHaveValue("Explain\n");
  expect(sent[0]).not.toHaveProperty("mode");
  await page.getByLabel("Review mode").selectOption("summary");
  await box.press("Enter");
  await expect(page.getByText("Received",{exact:true})).toBeVisible();
  await expect(page.locator(".assistant strong").first()).toHaveText("Received");
  await expect(page.locator(".assistant img")).toHaveCount(0);
  await expect(page.getByText("Answer findings (1)")).toBeVisible();
  await expect(page.locator(".findings-list article")).toHaveCount(25);
  expect(sent[1].mode).toBe("summary");
});

test("credentials are opt-in, forgettable and origin-bound", async ({page}) => {
  await page.goto("/");
  await page.getByText("API connection").click();
  const key = page.getByLabel("Service API key");
  await key.fill("fixture");
  await page.getByText("Save settings").click();
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
  await page.getByLabel(/Remember keys/).check();
  await page.getByText("Save settings").click();
  await page.reload();
  await page.getByText("API connection").click();
  await expect(key).toHaveValue("fixture");
  await page.getByText("Forget keys").click();
  await expect(key).toHaveValue("");
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
  await key.fill("fixture");
  await page.getByLabel("Backend API address").fill("http://example.org");
  await expect(key).toHaveValue("");
  await page.getByText("Check connection").click();
  await expect(page.getByText(/only on loopback/)).toBeVisible();
});

test("mobile connection panel and incomplete review recovery", async ({page}) => {
  await page.setViewportSize({width: 360, height: 700});
  await page.route("**/v1/repos/ingest", route => route.fulfill({json:{
    repo_id:"abc", commit_sha:"fixture", file_count:1, languages:["python"],
    static_findings:[], scanners_ran:[], scanners_skipped:["Example unavailable"], telemetry:null,
  }}));
  await page.route("**/v1/agent/ask", route => route.fulfill({
    contentType:"text/event-stream", body:'event: step\r\ndata: {"name":"analysis_analysis"}\r\n\r\n'
  }));
  await page.goto("/");
  await page.getByText("API connection").click();
  const bounds = await page.locator(".connection-panel").boundingBox();
  expect(bounds!.x).toBeGreaterThanOrEqual(0);
  expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(360);
  await page.getByLabel("Service API key").fill("synthetic");
  await page.getByText("API connection").click();
  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/demo");
  await page.getByText("Analyze \u2192").click();
  await page.getByText(/Skipped checks/).click();
  await expect(page.getByText("Example unavailable")).toBeVisible();
  const box = page.getByLabel("Ask about this repository");
  await box.fill("Try again");
  await page.getByRole("button",{name:"Send question"}).click();
  await expect(page.getByRole("alert")).toContainText("before a result");
  await expect(box).toHaveValue("Try again");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
});

test("dark autofill uses the theme foreground and surface", async ({page, context}) => {
  await page.goto("/");
  await page.getByText("Dark", {exact:true}).click();
  const session = await context.newCDPSession(page);
  await session.send("DOM.enable");
  await session.send("CSS.enable");
  const {root} = await session.send("DOM.getDocument");
  const {nodeId} = await session.send("DOM.querySelector", {nodeId: root.nodeId, selector:".url-row input"});
  await session.send("CSS.forcePseudoState", {nodeId, forcedPseudoClasses:["autofill"]});
  const field = page.getByLabel("Public GitHub repository URL");
  await expect(field).toHaveCSS("-webkit-text-fill-color", "rgb(241, 238, 231)");
  await expect(field).toHaveCSS("box-shadow", /1000px/);
});
