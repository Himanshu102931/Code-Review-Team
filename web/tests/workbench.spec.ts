import { expect, test } from "@playwright/test";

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
  await expect(page.locator("article")).toHaveCount(25);
  await expect(page.getByText("51 of 51")).toHaveCount(0);
  await expect(page.getByText("25 of 51")).toBeVisible();
  await expect(page.getByText("Suggestions", {exact:true})).toBeVisible();
  await expect(page.getByText(/Suggestion only/)).toBeHidden();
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
    static_findings: [findingA, fixtureA, suggestionA],
    scanners_ran: ["gitleaks", "ruff", "bandit"],
    scanners_skipped: ["A skipped semgrep", "A skipped oxlint"], cache_hit: true,
  };
  const scanB = {
    repo_id: "repo-b", commit_sha: "bbbbbbbbbbbb", file_count: 1, languages: ["python"],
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
  await page.getByText("API connection").click();

  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/a");
  await page.getByText("Analyze \u2192").click();
  await expect(page.getByText("1 of 1")).toBeVisible();
  await expect(page.getByText("A production finding")).toBeVisible();
  await page.getByLabel("Show tests").check();
  await expect(page.getByText("2 of 2")).toBeVisible();
  await expect(page.getByText("A fixture finding")).toBeVisible();
  const box = page.getByLabel("Ask about this repository");
  await box.fill("Question A");
  await box.press("Enter");
  await expect(page.getByText("Answer A", { exact: true })).toBeVisible();
  await expect(page.getByText("Answer findings (1)")).toBeVisible();

  await page.getByLabel("Public GitHub repository URL").fill("https://github.com/example/b");
  await page.getByText("Analyze \u2192").click();
  await expect(page.getByText("B production finding")).toBeVisible();
  await expect(page.getByText("A fixture finding")).toHaveCount(0);
  await box.fill("Question B");
  await box.press("Enter");
  await expect(page.getByText("Answer B", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Sessions" }).click();
  await page.locator(".history-item", { hasText: "Session B" }).click();
  await expect(page.getByText("Answer B", { exact: true })).toBeVisible();
  await expect(page.getByText("B production finding")).toBeVisible();
  await expect(page.locator(".repo-strip")).toContainText("bbbbbbbbbbbb");

  await page.getByRole("button", { name: "Sessions" }).click();
  await page.locator(".history-item", { hasText: "Session A" }).click();
  await expect(page.getByText("2 of 2")).toBeVisible();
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
  await expect(page.getByText("1 of 1")).toBeVisible();
  await expect(page.getByText("A production finding")).toBeVisible();
  await expect(page.getByText("A fixture finding")).toHaveCount(0);
  await expect(page.locator(".repo-strip")).toContainText("aaaaaaaaaaaa");
  await page.getByLabel("Show tests").check();
  await expect(page.getByText("2 of 2")).toBeVisible();
  await expect(page.getByText("A fixture finding")).toBeVisible();
  await expect(page.getByText("Skipped checks (2)")).toBeVisible();

  await page.getByRole("button", { name: "Sessions" }).click();
  await page.locator(".history-item", { hasText: "Session C" }).click();
  await expect(page.getByText("Answer C", { exact: true })).toBeVisible();
  await expect(page.getByText(/Scan report unavailable/)).toBeVisible();
  await expect(page.getByText("No findings were returned for this repository scan.")).toHaveCount(0);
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
