import { expect, test, type Page } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  await page.route("**/v1/guest/session", route =>
    route.fulfill({ status: 404, json: { detail: "Guest access is disabled" } }));
});

async function connect(page: Page, key = "synthetic") {
  await page.getByText("API connection").click();
  await page.getByLabel("Service API key").fill(key);
  await page.getByText("Save settings").click();
  await expect(page.locator(".connection-panel")).toHaveCount(0);
}

test("dark controls, connection, pagination and question submission", async ({ page, baseURL }) => {
  const findings = Array.from({ length: 51 }, (_, i) => ({
    category: "bug", severity: "low", file: "app.py", line_start: i + 1, line_end: i + 1,
    evidence_snippet: "pass", explanation: "Example",
  }));
  findings.push({...findings[0], file:"tests/test_demo.py", category:"security"});
  findings.push({...findings[0], category:"lint", explanation:"Suggestion only"});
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
  await expect(page.getByRole("heading", {name: "Repository overview"})).toBeVisible();
  await expect(page.getByText("View findings \u2192")).toBeVisible();
  await expect(page.locator("article")).toHaveCount(0);
  await page.getByText("View findings \u2192").click();
  await expect(page.getByRole("button", {name: "Summary", exact: true})).toBeVisible();
  await expect(page.getByRole("button", {name: "Detailed findings", exact: true})).toBeVisible();
  await page.getByRole("button", {name: "Detailed findings", exact: true}).click();
  await expect(page.locator("article")).toHaveCount(10);
  await expect(page.getByText("1\u201310 of 51")).toBeVisible();
  await expect(page.getByText("Page 1 of 6")).toBeVisible();
  await expect(page.getByText("Suggestions", {exact:true})).toBeVisible();
  await expect(page.getByText(/Suggestion only/)).toBeHidden();
  await expect(page.getByText(/secret.*test/i).first()).toBeVisible();
  await page.getByRole("button", {name: "Next"}).click();
  await expect(page.getByText("11\u201320 of 51")).toBeVisible();
  await expect(page.getByRole("button", {name: "Previous"})).toBeEnabled();
  await page.getByLabel("Filter by severity").selectOption("low");
  await expect(page.getByText("1\u201310 of 50", {exact: true})).toBeVisible();
  await expect(page.getByRole("button", {name: "Previous"})).toBeDisabled();
  await page.getByLabel("Show tests").check();
  await expect(page.getByText("1\u201310 of 51", {exact: true})).toBeVisible();
  await page.getByLabel("Show tests").uncheck();
  const box = page.getByLabel("Ask about this repository");
  await expect(box).toHaveCSS("color", "rgb(241, 238, 231)");
  await box.fill("Explain");
  await box.press("Shift+Enter");
  await expect(box).toHaveValue("Explain\n");
  await box.press("Enter");
  await expect(box).toHaveValue("Explain\n");
  expect(sent[0]).not.toHaveProperty("mode");
  expect(sent[0].depth).toBe("quick");
  await page.getByLabel("Review mode").selectOption("summary");
  await box.press("Enter");
  await expect(page.getByText("Received",{exact:true})).toBeVisible();
  await expect(page.locator(".assistant strong").first()).toHaveText("Received");
  await expect(page.locator(".assistant img")).toHaveCount(0);
  await expect(page.getByText("Answer findings (1)")).toBeVisible();
  await expect(page.locator(".findings-list article")).toHaveCount(10);
  expect(sent[1].mode).toBe("summary");
});

test("saved sessions restore cached scan reports and distinguish unavailable scans", async ({ page }) => {
  const telemetry = { latency_ms: 1, llm_calls: 0, cache_hit: false };
  const findingA = {
    rule: "ruff:E501", category: "bug", severity: "medium", file: "src/a.py",
    line_start: 2, line_end: 2, evidence_snippet: "print('a')", explanation: "A production finding",
  };
  const fixtureA = {
    rule: "Bandit B602", category: "security", severity: "high", file: "fixtures/test_a.py",
    line_start: 3, line_end: 3, evidence_snippet: "subprocess.run(x, shell=True)",
    explanation: "A fixture finding",
  };
  const suggestionA = {
    rule: "radon", category: "lint", severity: "info", file: "src/a.py",
    line_start: 4, line_end: 4, evidence_snippet: "x = 1", explanation: "A suggestion only",
  };
  const findingB = {
    rule: "ruff:F401", category: "bug", severity: "high", file: "src/b.py",
    line_start: 7, line_end: 7, evidence_snippet: "import os", explanation: "B production finding",
  };
  const answerFindingA = {
    rule: "A-answer", category: "security", severity: "high", file: "src/a.py",
    line_start: 2, line_end: 2, evidence_snippet: "print('a')", explanation: "A answer finding",
  };
  const answerFindingB = {
    rule: "B-answer", category: "security", severity: "high", file: "src/b.py",
    line_start: 7, line_end: 7, evidence_snippet: "import os", explanation: "B answer finding",
  };
  const scanA = {
    repo_id: "repo-a", commit_sha: "aaaaaaaaaaaa", file_count: 2, languages: ["python"],
    overview: "Project A is a small Python service that validates catalog records before they are published.",
    static_findings: [findingA, fixtureA, suggestionA],
    scanners_ran: ["gitleaks", "ruff", "bandit"],
    scanners_skipped: ["A skipped semgrep", "A skipped oxlint"], cache_hit: true,
  };
  const scanB = {
    repo_id: "repo-b", commit_sha: "bbbbbbbbbbbb", file_count: 1, languages: ["python"],
    overview: "Project B listens for catalog updates and forwards them to a regional queue.",
    static_findings: [findingB], scanners_ran: ["ruff"],
    scanners_skipped: ["B skipped check"], cache_hit: true,
  };
  const sessions = [
    { id: "sess-a", repo_id: "repo-a", title: "Session A", created_at: 1, updated_at: 4, message_count: 2 },
    { id: "sess-b", repo_id: "repo-b", title: "Session B", created_at: 2, updated_at: 3, message_count: 2 },
    { id: "sess-c", repo_id: "repo-c", title: "Session C", created_at: 3, updated_at: 2, message_count: 2 },
  ];
  const sessionPayloads: Record<string, unknown> = {
    "sess-a": {
      session_id: "sess-a", source_available: true, scan_available: true, repository: scanA,
      messages: [
        { role: "user", content: "Question A", created_at: 1, findings: [] },
        { role: "assistant", content: "**Answer A**", created_at: 2, findings: [answerFindingA] },
      ],
    },
    "sess-b": {
      session_id: "sess-b", source_available: true, scan_available: true, repository: scanB,
      messages: [
        { role: "user", content: "Question B", created_at: 1, findings: [] },
        { role: "assistant", content: "**Answer B**", created_at: 2, findings: [answerFindingB] },
      ],
    },
    "sess-c": {
      session_id: "sess-c", source_available: true, scan_available: false, repository: null,
      messages: [
        { role: "user", content: "Question C", created_at: 1, findings: [] },
        { role: "assistant", content: "**Answer C**", created_at: 2, findings: [] },
      ],
    },
  };
  await page.route("https://fonts.**/*", route => route.abort());
  await page.route("**/v1/sessions", route => route.fulfill({ json: { sessions } }));
  await page.route("**/v1/sessions/*/messages", route => {
    const id = new URL(route.request().url()).pathname.split("/")[3];
    return route.fulfill({ json: sessionPayloads[id] });
  });
  await page.route("**/v1/repos/ingest", route => {
    const body = route.request().postData() ?? "";
    if (body.includes("github.com/example/a")) return route.fulfill({ json: { ...scanA, telemetry } });
    if (body.includes("github.com/example/b")) return route.fulfill({ json: { ...scanB, telemetry } });
    return route.fulfill({ status: 422, json: { detail: "Unexpected repository" } });
  });
  await page.route("**/v1/agent/ask", route => {
    const body = route.request().postDataJSON() as { repo_id?: string };
    const result = body.repo_id === "repo-a"
      ? { session_id: "sess-a", answer: "**Answer A**", findings: [answerFindingA], telemetry }
      : { session_id: "sess-b", answer: "**Answer B**", findings: [answerFindingB], telemetry };
    return route.fulfill({
      contentType: "text/event-stream",
      body: "event: result\ndata: " + JSON.stringify(result) + "\n\n",
    });
  });

  await page.goto("/");
  await page.getByText("API connection").click();
  await page.getByLabel("Service API key").fill("fixture-key");
  await page.getByLabel(/Remember keys/).check();
  await page.getByText("Save settings").click();
  await expect(page.locator(".connection-panel")).toHaveCount(0);

  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/a");
  await page.getByText("Analyze \u2192").click();
  await expect(page.getByText("Project A is a small Python service")).toBeVisible();
  await expect(page.getByText("Skipped checks (2)")).toBeVisible();
  await page.getByText("View findings \u2192").click();
  await expect(page.getByText("2 scanner findings in a partial scan")).toBeVisible();
  await page.getByRole("button", {name: "Open detailed findings"}).click();
  await expect(page.locator(".findings-list article")).toHaveCount(1);
  await expect(page.getByText("A production finding")).toBeVisible();
  await page.getByLabel("Show tests").check();
  await expect(page.locator(".findings-list article")).toHaveCount(2);
  await expect(page.getByText("A fixture finding")).toBeVisible();
  const box = page.getByLabel("Ask about this repository");
  await box.fill("Question A");
  await box.press("Enter");
  await expect(page.getByText("Answer A", { exact: true })).toBeVisible();
  await expect(page.getByText("Answer findings (1)")).toBeVisible();

  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/b");
  await page.getByText("Analyze \u2192").click();
  await expect(page.getByText("Project B listens for catalog updates")).toBeVisible();
  await page.getByText("View findings \u2192").click();
  await page.getByRole("button", {name: "Open detailed findings"}).click();
  await expect(page.getByText("B production finding")).toBeVisible();
  await expect(page.getByText("A fixture finding")).toHaveCount(0);
  await box.fill("Question B");
  await box.press("Enter");
  await expect(page.getByText("Answer B", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Sessions" }).click();
  await page.locator(".history-item", { hasText: "Session B" }).click();
  await expect(page.getByText("Answer B", { exact: true })).toBeVisible();
  await page.getByText("View findings \u2192").click();
  await page.getByRole("button", { name: "Detailed findings", exact: true }).click();
  await expect(page.getByText("B production finding")).toBeVisible();
  await expect(page.locator(".repo-strip")).toContainText("bbbbbbbbbbbb");

  await page.getByRole("button", { name: "Sessions" }).click();
  await page.locator(".history-item", { hasText: "Session A" }).click();
  await expect(page.getByText("Project A is a small Python service")).toBeVisible();
  await page.getByText("View findings \u2192").click();
  await page.getByRole("button", {name: "Open detailed findings"}).click();
  await expect(page.locator(".findings-list article")).toHaveCount(1);
  await page.getByLabel("Show tests").check();
  await expect(page.locator(".findings-list article")).toHaveCount(2);
  await expect(page.getByText("A fixture finding")).toBeVisible();
  await expect(page.getByText("B production finding")).toHaveCount(0);
  await expect(page.locator(".repo-strip")).toContainText("aaaaaaaaaaaa");
  await page.getByText("Skipped checks (2)").click();
  await expect(page.getByText("A skipped semgrep")).toBeVisible();
  await expect(page.getByText("A skipped oxlint")).toBeVisible();
  await page.getByText("Scanner coverage").click();
  await expect(page.getByText("Ran: gitleaks, ruff, bandit")).toBeVisible();
  await expect(page.getByText("Suggestions", { exact: true })).toBeVisible();
  await page.getByText("Suggestions", { exact: true }).click();
  await page.getByText("radon \u00b7 src/a.py (1)").click();
  await expect(page.getByText(/A suggestion only/)).toBeVisible();
  await expect(page.getByText("Answer A", { exact: true })).toBeVisible();
  await page.getByText("Answer findings (1)").click();
  await expect(page.getByText("A answer finding")).toBeVisible();

  await page.reload();
  await page.getByRole("button", { name: "Sessions" }).click();
  await page.locator(".history-item", { hasText: "Session A" }).click();
  await expect(page.getByText("Project A is a small Python service")).toBeVisible();
  await page.getByText("View findings \u2192").click();
  await page.getByRole("button", {name: "Open detailed findings"}).click();
  await expect(page.locator(".findings-list article")).toHaveCount(1);
  await expect(page.getByText("A production finding")).toBeVisible();
  await expect(page.getByText("A fixture finding")).toHaveCount(0);
  await expect(page.locator(".repo-strip")).toContainText("aaaaaaaaaaaa");
  await page.getByLabel("Show tests").check();
  await expect(page.locator(".findings-list article")).toHaveCount(2);
  await expect(page.getByText("A fixture finding")).toBeVisible();
  await expect(page.getByText("Skipped checks (2)")).toBeVisible();

  await page.getByRole("button", { name: "Sessions" }).click();
  await page.locator(".history-item", { hasText: "Session C" }).click();
  await expect(page.getByText("Answer C", { exact: true })).toBeVisible();
  await expect(page.getByText(/Scan report unavailable/)).toBeVisible();
  await expect(page.getByText("A fixture finding")).toHaveCount(0);
  await expect(page.getByText("A production finding")).toHaveCount(0);
  await expect(page.getByText("Skipped checks (2)")).toHaveCount(0);
  await expect(page.locator(".repo-strip")).toHaveCount(0);
});

test("credentials are opt-in, forgettable and origin-bound", async ({page}) => {
  await page.goto("/");
  await page.getByText("API connection").click();
  const key = page.getByLabel("Service API key");
  await key.fill("fixture");
  await page.getByText("Save settings").click();
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
  await expect(page.locator(".connection-panel")).toHaveCount(0);
  await page.getByText("API connection").click();
  await page.getByLabel(/Remember keys/).check();
  await page.getByText("Save settings").click();
  await expect(page.locator(".connection-panel")).toHaveCount(0);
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

test("settings panel closes on save, outside click and Escape, but stays open on failed save", async ({page}) => {
  await page.goto("/");
  await page.getByText("API connection").click();
  await page.getByLabel("Service API key").fill("fixture-key");
  await page.getByLabel("Backend API address").fill("http://example.org");
  await page.getByText("Save settings").click();
  await expect(page.getByText(/only on loopback/)).toBeVisible();
  await expect(page.locator(".connection-panel")).toBeVisible();

  await page.getByLabel("Backend API address").fill(page.url().replace(/\/$/, ""));
  await page.getByText("Save settings").click();
  await expect(page.locator(".connection-panel")).toHaveCount(0);

  await page.getByText("API connection").click();
  await page.keyboard.press("Escape");
  await expect(page.locator(".connection-panel")).toHaveCount(0);

  await page.getByText("API connection").click();
  await page.mouse.click(10, 450);
  await expect(page.locator(".connection-panel")).toHaveCount(0);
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

test("saved session with stale source keeps conversation and asks for re-analysis", async ({page}) => {
  await page.route("https://fonts.**/*", route => route.abort());
  await page.route("**/v1/sessions", route => route.fulfill({ json: { sessions: [
    { id: "sess-stale", repo_id: "repo-stale", title: "Stale session", created_at: 1, updated_at: 2, message_count: 2 },
  ] } }));
  await page.route("**/v1/sessions/*/messages", route => route.fulfill({ json: {
    session_id: "sess-stale", source_available: false, scan_available: false, repository: null,
    messages: [
      { role: "user", content: "Saved question", created_at: 1, findings: [] },
      { role: "assistant", content: "**Saved answer**", created_at: 2, findings: [{
        rule: "stale-answer", category: "bug", severity: "low", file: "app.py",
        line_start: 1, line_end: 1, evidence_snippet: "VALUE = 1", explanation: "Saved answer evidence",
      }] },
    ],
  } }));
  await page.goto("/");
  await page.getByText("API connection").click();
  await page.getByLabel("Service API key").fill("fixture-key");
  await page.getByText("Save settings").click();
  await page.getByRole("button", { name: "Sessions" }).click();
  await page.locator(".history-item", { hasText: "Stale session" }).click();
  await expect(page.getByText("Saved question", { exact: true })).toBeVisible();
  await expect(page.getByText("Saved answer", { exact: true })).toBeVisible();
  await expect(page.getByText("Answer findings (1)")).toBeVisible();
  await expect(page.getByText(/Analyze the same repository revision/)).toBeVisible();
  await expect(page.getByLabel("Ask about this repository")).toBeDisabled();
  await expect(page.getByRole("button", { name: "Send question" })).toBeDisabled();
});

test("50 findings paginate by 10 after filters and keep critical findings discoverable from the overview", async ({page}) => {
  const findings = Array.from({ length: 50 }, (_, i) => ({
    category: "bug", severity: i < 2 ? "critical" : "medium", file: `src/mod${i}.py`,
    line_start: i + 1, line_end: i + 1, evidence_snippet: "value = 1",
    explanation: `Finding ${i}`,
  }));
  const telemetry = { latency_ms: 1, llm_calls: 0, cache_hit: false };
  await page.route("https://fonts.**/*", route => route.abort());
  await page.route("**/v1/repos/ingest", route => route.fulfill({ json: {
    repo_id: "fixture", commit_sha: "0123456789", file_count: 50, languages: ["python"],
    overview: "A compact overview of the analyzed repository generated locally from its README.",
    static_findings: findings, scanners_ran: ["gitleaks", "ruff"],
    scanners_skipped: ["semgrep unavailable"], telemetry,
  }}));
  await page.goto("/");
  await connect(page);
  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/demo");
  await page.getByText("Analyze \u2192").click();
  await expect(page.getByText("A compact overview of the analyzed repository")).toBeVisible();
  await expect(page.getByText("2 critical findings")).toBeVisible();
  await expect(page.getByText("Skipped checks (1)")).toBeVisible();
  await page.getByText("2 critical findings").click();
  await expect(page.locator(".findings-list article")).toHaveCount(2);
  await expect(page.getByLabel("Filter by severity")).toHaveValue("critical");

  await page.getByLabel("Filter by severity").selectOption("all");
  await expect(page.getByText("1\u201310 of 50")).toBeVisible();
  await expect(page.locator(".findings-list article")).toHaveCount(10);
  const initialHeight = await page.evaluate(() => document.documentElement.scrollHeight);
  for (let current = 1; current < 5; current++) {
    await page.getByRole("button", { name: "Next" }).click();
    await expect(page.getByText(`Page ${current + 1} of 5`)).toBeVisible();
    await expect(page.locator(".findings-list article")).toHaveCount(10);
  }
  await expect(page.getByText("41\u201350 of 50")).toBeVisible();
  await expect(page.getByRole("button", { name: "Next" })).toBeDisabled();
  expect(await page.evaluate(() => document.documentElement.scrollHeight)).toBe(initialHeight);

  await page.getByLabel("Filter by severity").selectOption("medium");
  await expect(page.getByText("1\u201310 of 48")).toBeVisible();
  await expect(page.getByRole("button", { name: "Previous" })).toBeDisabled();
  await page.getByRole("button", { name: "Summary", exact: true }).click();
  await expect(page.getByText("50 scanner findings in a partial scan")).toBeVisible();
  await expect(page.getByText("Highest priority: 2 critical, 0 high severity")).toBeVisible();
});

test("suggested questions submit once and answer depth defaults to Quick README with code fallback", async ({page}) => {
  const telemetry = { latency_ms: 1, llm_calls: 1, cache_hit: false };
  const requests: Record<string, unknown>[] = [];
  await page.route("https://fonts.**/*", route => route.abort());
  await page.route("**/v1/repos/ingest", route => route.fulfill({ json: {
    repo_id: "fixture", commit_sha: "0123456789", file_count: 2, languages: ["python"],
    overview: "A small repository overview.",
    static_findings: [], scanners_ran: ["gitleaks"], scanners_skipped: [], telemetry,
  }}));
  await page.route("**/v1/agent/ask", route => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    requests.push(body);
    const isQuick = body.depth === "quick";
    return route.fulfill({ contentType: "text/event-stream", body: "event: result\ndata: " + JSON.stringify({
      answer: isQuick ? "From README: a compact service." : "Confirmed in src/main.py line 4.",
      findings: [], telemetry, answer_source: isQuick ? "readme" : "code",
    }) + "\n\n" });
  });
  await page.goto("/");
  await connect(page);
  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/demo");
  await page.getByText("Analyze \u2192").click();
  await expect(page.getByRole("button", {name: "Quick \u00b7 README"})).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByLabel("Review mode").locator("option", { hasText: "Big-O" })).toHaveCount(0);

  await page.getByRole("button", { name: "What does this project implement?" }).click();
  await expect(page.getByText("From README: a compact service.")).toBeVisible();
  expect(requests).toHaveLength(1);
  expect(requests[0]).toMatchObject({
    query: "What does this project implement?", depth: "quick",
  });
  await expect(page.getByText("From README \u00b7 not checked against code")).toBeVisible();

  await page.getByRole("button", { name: "Search the code" }).click();
  await expect(page.getByText("Confirmed in src/main.py line 4.")).toBeVisible();
  expect(requests).toHaveLength(2);
  expect(requests[1]).toMatchObject({
    query: "What does this project implement?", depth: "in_depth",
  });
  await expect(page.getByText("From README \u00b7 not checked against code")).toHaveCount(1);

  await page.getByLabel("Review mode").selectOption("security");
  await expect(page.getByRole("button", {name: "In-depth \u00b7 Code"})).toHaveAttribute("aria-pressed", "true");
});

test("question input stays above the fold on laptops and chat history scrolls independently", async ({page}) => {
  const telemetry = { latency_ms: 1, llm_calls: 0, cache_hit: false };
  const findings = Array.from({ length: 20 }, (_, i) => ({
    category: "bug", severity: "medium", file: "app.py", line_start: i + 1, line_end: i + 1,
    evidence_snippet: "pass", explanation: "Finding",
  }));
  await page.route("https://fonts.**/*", route => route.abort());
  await page.route("**/v1/repos/ingest", route => route.fulfill({ json: {
    repo_id: "fixture", commit_sha: "0123456789", file_count: 1, languages: ["python"],
    overview: "Short local overview from the README of this repository.",
    static_findings: findings, scanners_ran: ["gitleaks"], scanners_skipped: [], telemetry,
  }}));
  for (const viewport of [{ width: 1366, height: 768 }, { width: 1920, height: 1080 }]) {
    await page.setViewportSize(viewport);
    await page.goto("/");
    await connect(page);
    await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/demo");
    await page.getByText("Analyze \u2192").click();
    const box = page.getByLabel("Ask about this repository");
    await expect(box).toBeVisible();
    const bounds = await box.boundingBox();
    expect(bounds!.y + bounds!.height).toBeLessThanOrEqual(viewport.height);
    await expect(page.getByRole("button", { name: "Send question" })).toBeVisible();
    await box.fill("Draft preserved");
    await page.getByText("API connection").click();
    await expect(page.getByLabel("Service API key")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(box).toHaveValue("Draft preserved");
    await page.evaluate(() => {
      const body = document.querySelector(".chat-body") as HTMLElement;
      body.scrollTop = body.scrollHeight;
    });
    const scrollable = await page.locator(".chat-body").evaluate(el => el.scrollHeight > el.clientHeight);
    if (scrollable) {
      await expect(page.getByLabel("Ask about this repository")).toBeVisible();
    }
  }

  await page.setViewportSize({ width: 360, height: 700 });
  await page.goto("/");
  await connect(page);
  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/demo");
  await page.getByText("Analyze \u2192").click();
  await expect(page.locator(".ask-form")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
});

test("saved README answers restore their source label and Search the code action", async ({page}) => {
  const telemetry = { latency_ms: 1, llm_calls: 1, cache_hit: false };
  const question = "What does this project implement?";
  const answer = "From README: a compact queue service.";
  const overview = "A local overview from the README of this repository.";
  const requests: Record<string, unknown>[] = [];
  const repository = {
    repo_id: "fixture", commit_sha: "0123456789", file_count: 2, languages: ["python"],
    overview, static_findings: [], scanners_ran: ["gitleaks"], scanners_skipped: [], cache_hit: true,
  };
  await page.route("https://fonts.**/*", route => route.abort());
  await page.route("**/v1/repos/ingest", route => route.fulfill({ json: { ...repository, telemetry } }));
  await page.route("**/v1/agent/ask", route => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    requests.push(body);
    return route.fulfill({ contentType: "text/event-stream", body: "event: result\ndata: " + JSON.stringify({
      answer, findings: [], telemetry, session_id: "saved-quick", answer_source: "readme",
    }) + "\n\n" });
  });
  await page.route("**/v1/sessions", route => route.fulfill({ json: { sessions: [{
    id: "saved-quick", repo_id: "fixture", title: question,
    created_at: 1, updated_at: 1, message_count: 2,
  }] } }));
  await page.route("**/v1/sessions/saved-quick/messages", route => route.fulfill({ json: {
    source_available: true, scan_available: true, session_id: "saved-quick", repository,
    messages: [
      { role: "user", content: question, created_at: 1, answer_source: "code", question: null },
      { role: "assistant", content: answer, created_at: 1, answer_source: "readme", question, findings: [] },
    ],
  } }));

  await page.goto("/");
  await connect(page);
  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/demo");
  await page.getByText("Analyze \u2192").click();
  await page.getByRole("button", { name: question }).click();
  await expect(page.getByText("From README \u00b7 not checked against code")).toBeVisible();

  await page.reload();
  await connect(page);
  await page.getByRole("button", { name: "Sessions" }).click();
  await page.locator(".history-item", { hasText: question }).click();
  await expect(page.getByText(answer, { exact: true })).toBeVisible();
  await expect(page.getByText("From README \u00b7 not checked against code")).toBeVisible();
  await expect(page.getByText(overview)).toBeVisible();

  await page.getByRole("button", { name: "Search the code" }).click();
  await expect.poll(() => requests.length).toBe(2);
  expect(requests[1]).toMatchObject({
    query: question, depth: "in_depth", session_id: "saved-quick",
  });
});

test("guest analyzes and asks without entering credentials", async ({ page }) => {
  const telemetry = { latency_ms: 1, llm_calls: 1, cache_hit: false };
  const question = "What does this project implement?";
  const answer = "A queue service backed by the README.";
  const overview = "A local overview from the README of this repository.";
  const headers: Record<string, string>[] = [];
  await page.route("https://fonts.**/*", route => route.abort());
  await page.route("**/v1/guest/session", route => route.fulfill({
    json: { guest: true },
    headers: { "set-cookie": "crt_guest=synthetic-guest-cookie; HttpOnly; Path=/; SameSite=Lax" },
  }));
  await page.route("**/v1/repos/ingest", route => {
    headers.push(route.request().headers());
    return route.fulfill({ json: {
      repo_id: "fixture", commit_sha: "0123456789", file_count: 2, languages: ["python"],
      overview, static_findings: [], scanners_ran: ["gitleaks"], scanners_skipped: [], telemetry,
    } });
  });
  await page.route("**/v1/agent/ask", route => {
    headers.push(route.request().headers());
    return route.fulfill({ contentType: "text/event-stream", body: "event: result\ndata: " + JSON.stringify({
      answer, findings: [], telemetry, session_id: "guest-session", answer_source: "readme",
    }) + "\n\n" });
  });
  await page.route("**/v1/sessions", route => route.fulfill({ json: { sessions: [] } }));

  await page.goto("/");
  await expect.poll(async () =>
    (await page.context().cookies()).some(c => c.name === "crt_guest" && c.value === "synthetic-guest-cookie")
  ).toBe(true);
  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/demo");
  await page.getByText("Analyze \u2192").click();
  await expect(page.getByText(overview)).toBeVisible();
  await page.getByLabel("Ask about this repository").fill(question);
  await page.getByLabel("Ask about this repository").press("Enter");
  await expect(page.getByText(answer, { exact: true })).toBeVisible();
  await expect(page.getByText("From README \u00b7 not checked against code")).toBeVisible();
  expect(headers.length).toBe(2);
  for (const sent of headers) {
    expect(sent["cookie"]).toContain("crt_guest=synthetic-guest-cookie");
    expect(sent["x-api-key"]).toBeUndefined();
  }
  expect(await page.evaluate(() => [sessionStorage.length, localStorage.length])).toEqual([0, 0]);

  await page.getByRole("button", { name: "Advanced settings" }).click();
  await expect(page.locator(".connection-panel select").first()).toBeVisible();
  await expect(page.getByText("Use a service API key", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Backend API address")).toBeHidden();
  await page.getByText("Use a service API key", { exact: true }).click();
  await expect(page.getByLabel("Backend API address")).toBeVisible();
  await expect(page.getByLabel("Service API key")).toBeVisible();
  await page.getByRole("button", { name: "Check connection" }).click();
  await expect(page.getByText("Guest access active. The server provider is used for AI answers.")).toBeVisible();
});

test("two browser contexts keep independent guest session ownership", async ({ browser }) => {
  const telemetry = { latency_ms: 1, llm_calls: 0, cache_hit: false };
  const owned = new Map<string, { id: string; repo_id: string; title: string; created_at: number; updated_at: number; message_count: number }[]>();
  const ownerOf = (cookie: string) => cookie.match(/crt_guest=([^;]+)/)?.[1] ?? "";
  const guestContext = async (name: string) => {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.route("https://fonts.**/*", route => route.abort());
    await page.route("**/v1/guest/session", route => route.fulfill({
      json: { guest: true },
      headers: { "set-cookie": `crt_guest=guest-${name}; HttpOnly; Path=/; SameSite=Lax` },
    }));
    await page.route("**/v1/repos/ingest", route => route.fulfill({ json: {
      repo_id: `repo-${name}`, commit_sha: "0123456789", file_count: 1, languages: ["python"],
      overview: "Overview", static_findings: [], scanners_ran: [], scanners_skipped: [], telemetry,
    } }));
    await page.route("**/v1/agent/ask", route => {
      const owner = ownerOf(route.request().headers()["cookie"] ?? "");
      const history = owned.get(owner) ?? [];
      history.push({ id: `session-${owner}`, repo_id: `repo-${owner}`, title: "Private question",
        created_at: 1, updated_at: 1, message_count: 2 });
      owned.set(owner, history);
      return route.fulfill({ contentType: "text/event-stream", body: "event: result\ndata: " + JSON.stringify({
        answer: "Private answer", findings: [], telemetry, session_id: `session-${owner}`,
      }) + "\n\n" });
    });
    await page.route("**/v1/sessions", route => route.fulfill({
      json: { sessions: owned.get(ownerOf(route.request().headers()["cookie"] ?? "")) ?? [] },
    }));
    await page.route("**/v1/sessions/*/messages", route => {
      const owner = ownerOf(route.request().headers()["cookie"] ?? "");
      const id = route.request().url().split("/v1/sessions/")[1].split("/")[0];
      if (id !== `session-${owner}`) return route.fulfill({ status: 404, json: { detail: "Session not found" } });
      return route.fulfill({ json: {
        source_available: true, scan_available: false, session_id: id,
        messages: [{ role: "assistant", content: "Private answer", created_at: 1, answer_source: "code", findings: [] }],
      } });
    });
    return { context, page };
  };

  const alice = await guestContext("alice");
  const bob = await guestContext("bob");
  try {
    for (const { page, context } of [alice, bob]) {
      await page.goto("/");
      await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/demo");
      await page.getByText("Analyze \u2192").click();
      await page.getByLabel("Ask about this repository").fill("What does this do?");
      await page.getByLabel("Ask about this repository").press("Enter");
      await expect(page.getByText("Private answer", { exact: true })).toBeVisible();
      await page.getByRole("button", { name: "Sessions" }).click();
      await expect(page.locator(".history-item")).toHaveCount(1);
      await expect(page.locator(".history-item")).toHaveText(/Private question/);
      expect(await context.cookies()).toEqual(expect.arrayContaining([
        expect.objectContaining({ name: "crt_guest", httpOnly: true, sameSite: "Lax" }),
      ]));
    }
    expect((await alice.context.cookies()).find(c => c.name === "crt_guest")?.value).toBe("guest-alice");
    expect((await bob.context.cookies()).find(c => c.name === "crt_guest")?.value).toBe("guest-bob");
    const forbidden = await bob.page.evaluate(async () =>
      (await fetch("/v1/sessions/session-guest-alice/messages")).status);
    expect(forbidden).toBe(404);
  } finally {
    await alice.context.close();
    await bob.context.close();
  }
});
