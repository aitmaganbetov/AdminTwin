// Сквозные сценарии «Оборудование и ВМ» и «ИИ-агенты» через обычный UI (Playwright).
// Стенд: cmd/admintwin-lab (эмуляторы SSH и Proxmox VE), ядро в dev-режиме БЕЗ симулятора (реальные коннекторы),
// оркестратор с офлайн-моделью, `next dev`. Запуск: node scripts/infra-e2e.cjs (WEB_URL, по умолчанию :3000).
/* eslint-disable @typescript-eslint/no-require-imports */
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const { execFileSync } = require("node:child_process");
const { chromium } = require("playwright");

const BASE = process.env.WEB_URL || "http://localhost:3000";
const ROOT = path.join(__dirname, "..", "..", "..");
const OUT = path.join(__dirname, "..", "docs", "screenshots");
const LAB = JSON.parse(fs.readFileSync(path.join(ROOT, ".lab", "lab.json"), "utf8"));
const CA = fs.readFileSync(path.join(ROOT, ".lab", "proxmox-ca.pem"), "utf8");
const COLLECTOR = path.join(ROOT, "bin", process.platform === "win32" ? "admintwin-collector.exe" : "admintwin-collector");
const TENANT_A = "11111111-1111-4111-8111-111111111111";
const TENANT_B = "22222222-2222-4222-8222-222222222222";
const FIREWALL = "a0000000-0000-4000-8000-000000000001";
const APP_LINUX = "a0000000-0000-4000-8000-000000000003";

const results = [];
const consoleErrors = [];
function step(name, ok, detail) {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
async function shot(page, name) {
  fs.mkdirSync(OUT, { recursive: true });
  await page.screenshot({ path: path.join(OUT, `infra-${name}.png`), fullPage: true });
}
async function newPage(browser) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await ctx.newPage();
  page.setDefaultTimeout(20000);
  page.on("console", (m) => {
    if (m.type() === "error" && !/status of (401|403|404|409|422)/.test(m.text())) consoleErrors.push(m.text());
  });
  page.on("pageerror", (e) => consoleErrors.push(`pageerror: ${e.message}`));
  return { ctx, page };
}
async function devLogin(page, { actor = "alice", roles = ["tenant_admin"], scopes = [], tenant = TENANT_A } = {}) {
  await page.goto(`${BASE}/`);
  await page.waitForURL(/\/login/);
  await page.selectOption("[data-testid=dev-tenant]", tenant);
  await page.fill("#dev-actor", actor);
  for (const box of await page.$$('input[name="roles"]')) {
    const v = await box.getAttribute("value");
    if (roles.includes(v) !== (await box.isChecked())) await box.click();
  }
  for (const box of await page.$$('input[name="scopes"]')) {
    const v = await box.getAttribute("value");
    if (scopes.includes(v) !== (await box.isChecked())) await box.click();
  }
  await page.click("[data-testid=dev-login-submit]");
  await page.waitForURL((u) => !u.pathname.startsWith("/login"));
  await page.waitForSelector("header.header");
}

/** Мастер: тип → способ → параметры (+ новый профиль). Останавливается на шаге «Проверка связи». */
async function wizardParams(page, { type, method, name, address, port, profile, existingProfile }) {
  await page.goto(`${BASE}/infrastructure`);
  await page.click("[data-testid=add-connection]");
  await page.click(`[data-testid=type-${type}]`);
  await page.click(`[data-testid=method-${method}]`);
  await fillParams(page, { name, address, port, profile, existingProfile });
}
async function fillParams(page, { name, address, port, profile, existingProfile }) {
  await page.waitForSelector("[data-testid=step-params]");
  if (name !== undefined) await page.fill("#w-name", name);
  if (address !== undefined) await page.fill("#w-addr", address);
  if (port !== undefined) await page.fill("#w-port", String(port));
  if (profile) {
    if (await page.$("[data-testid=profile-new]")) await page.check("[data-testid=profile-new]");
    await page.waitForSelector("[data-testid=new-profile]");
    if (profile.kind && (await page.$("#np-kind"))) await page.selectOption("#np-kind", profile.kind);
    await page.fill("#np-name", profile.name);
    for (const [k, v] of Object.entries(profile.fields)) await page.fill(`#np-${k}`, v);
    if (profile.execution) await page.check("text=Использовать эту учётку и для исполнения");
    await page.click("[data-testid=save-profile]");
    await page.waitForFunction((n) => {
      const s = document.querySelector("[data-testid=profile-select]");
      return s && s.selectedOptions[0] && s.selectedOptions[0].textContent.includes(n);
    }, profile.name);
  } else if (existingProfile) {
    const value = await page.$eval("[data-testid=profile-select]", (s, n) => [...s.options].find((o) => o.textContent.includes(n))?.value, existingProfile);
    await page.selectOption("[data-testid=profile-select]", value);
  }
  await page.waitForFunction(() => document.querySelector("#w-scope")?.value);
  await page.click("[data-testid=to-test]");
  await page.waitForSelector("[data-testid=step-test]");
}
async function runTest(page) {
  const btn = await page.$("[data-testid=run-test]");
  if (btn) await btn.click();
  else await page.click("[data-testid=retry-test]");
  await page.waitForSelector("[data-testid=fingerprint], [data-testid=test-error], [data-testid=step-preview]", { timeout: 30000 });
}
async function saveAndWait(page) {
  await page.click("[data-testid=to-confirm]");
  await page.click("[data-testid=save-connection]");
  await page.waitForSelector("[data-testid=job-done]", { timeout: 40000 });
  return page.getAttribute("[data-testid=job-done]", "data-status");
}
async function registry(page, q = "") {
  await page.goto(`${BASE}/infrastructure`);
  if (q) await page.fill("#inf-q", q);
  await page.waitForSelector("[data-testid=infra-table]");
  await page.waitForTimeout(600);
  return page.$$eval("[data-testid=infra-table] tbody tr", (rows) =>
    rows.map((r) => ({
      name: r.getAttribute("data-object"),
      href: r.querySelector("a")?.getAttribute("href"),
      state: r.querySelector("[data-testid=conn-state]")?.getAttribute("data-state"),
      text: r.textContent,
    })),
  );
}

async function main() {
  const browser = await chromium.launch();
  const { page } = await newPage(browser);
  await devLogin(page);
  const web = LAB.linux.find((h) => h.name === "lab-web-01");
  const app = LAB.linux.find((h) => h.name === "lab-app-02");
  const [roU, roP] = LAB.ssh_users.read_only.split(" / ");
  const [opsU, opsP] = LAB.ssh_users.execution.split(" / ");

  // --- 1. Сервер: ошибка сети → исправление → ключ хоста → ошибка входа → исправление → сохранение → повторное обнаружение без дубля
  try {
    await wizardParams(page, { type: "linux_server", method: "ssh", name: "lab-app-02", address: app.address, port: 2299,
      profile: { name: "lab ro (wrong)", fields: { username: roU, password: "WRONG-pass" } } });
    await runTest(page);
    const netClass = await page.getAttribute("[data-testid=test-error]", "data-error-class");
    step("unreachable port → network_error shown with hint and retry", netClass === "network_error", netClass);
    await shot(page, "01-network-error");
    await page.click("[data-testid=fix-params]");
    await fillParams(page, { port: app.port });
    await runTest(page);
    const fp = await page.textContent("[data-testid=fingerprint]");
    step("SSH host key fingerprint shown before sending credentials", fp === app.fingerprint, fp);
    await page.check("[data-testid=confirm-key]");
    await page.click("[data-testid=accept-key]");
    await page.waitForSelector("[data-testid=test-error], [data-testid=step-preview]");
    const authClass = await page.getAttribute("[data-testid=test-error]", "data-error-class").catch(() => null);
    step("wrong password → auth_failed with hint", authClass === "auth_failed", authClass);
    await shot(page, "02-auth-error");
    await page.click("[data-testid=fix-params]");
    await fillParams(page, { profile: { name: "lab ro", fields: { username: roU, password: roP } } });
    await runTest(page);
    await page.waitForSelector("[data-testid=preview-table]");
    const previewRows = await page.$$eval("[data-testid=preview-table] tbody tr", (r) => r.length);
    step("connectivity ok → preview list", previewRows === 1, `rows=${previewRows}`);
    await shot(page, "03-preview");
    const status = await saveAndWait(page);
    step("connection saved and discovery completed", status === "completed", status);
    let rows = await registry(page, "lab-app-02");
    step("server in registry with state ok and source ssh", rows.length === 1 && rows[0].state === "ok" && /SSH/.test(rows[0].text), JSON.stringify(rows.map((r) => r.state)));
    await page.goto(`${BASE}/infrastructure`);
    const row = page.locator("tr", { hasText: "lab-app-02" }).filter({ has: page.locator("button") });
    await row.locator("button").first().click();
    await page.waitForTimeout(2500);
    rows = await registry(page, "lab-app-02");
    step("rediscovery keeps a single record (no duplicate)", rows.length === 1, `rows=${rows.length}`);
    await shot(page, "04-registry");
  } catch (e) {
    step("scenario 1 (server)", false, e.message);
    await shot(page, "err-1");
  }

  // --- 2. Гипервизор и ВМ без доступа к гостевой ОС
  let webId = null;
  try {
    await wizardParams(page, { type: "hypervisor", method: "proxmox_api", name: "pve-lab-01", address: LAB.proxmox.address, port: LAB.proxmox.port,
      profile: { name: "pve auditor", fields: { username: LAB.proxmox.token_id, token: LAB.proxmox.token_secret, ca_cert: CA } } });
    await runTest(page);
    await page.waitForSelector("[data-testid=preview-table]");
    const prev = await page.$$eval("[data-testid=preview-table] tbody tr", (r) => r.map((x) => x.textContent));
    step("hypervisor preview lists node and its VMs", prev.length === 4 && prev.some((t) => t.includes("pve-lab-01")), `rows=${prev.length}`);
    const status = await saveAndWait(page);
    step("hypervisor discovery completed", status === "completed", status);
    const all = await registry(page);
    const hv = all.find((r) => r.name === "pve-lab-01");
    const db = all.find((r) => r.name === "lab-db-01");
    step("hypervisor with VM count and VMs linked to it", !!hv && /ВМ: 3/.test(hv.text) && !!db && db.text.includes("pve-lab-01"), hv?.text);
    step("VM without guest OS access shown as 'via hypervisor'", db?.state === "via_hypervisor", db?.state);
    await page.goto(`${BASE}${db.href}`);
    await page.waitForSelector("[data-testid=hypervisor-access]");
    step("VM card: access via hypervisor and missing guest access explained", !!(await page.$("[data-testid=guest-missing]")));
    await shot(page, "05-vm-without-guest");
    webId = all.find((r) => r.name === "lab-web-01").href.split("/").pop();
  } catch (e) {
    step("scenario 2 (hypervisor)", false, e.message);
    await shot(page, "err-2");
  }

  // --- 3. Гостевая ОС ВМ по SSH: объединение с ВМ (без дубля), учётка исполнения, классификация
  try {
    await page.goto(`${BASE}/infrastructure/${webId}`);
    await page.click("text=Подключить гостевую ОС");
    await page.waitForSelector("[data-testid=step-params]");
    const prefilled = await page.inputValue("#w-addr");
    step("'connect guest OS' opens the wizard with the guest IP", prefilled === web.address, prefilled);
    await fillParams(page, { name: "lab-web-01 guest", port: web.port, profile: { name: "lab ops", fields: { username: opsU, password: opsP }, execution: true } });
    await runTest(page);
    await page.check("[data-testid=confirm-key]");
    await page.click("[data-testid=accept-key]");
    await page.waitForSelector("[data-testid=preview-table]");
    const note = await page.textContent("[data-testid=preview-table]");
    step("preview says the host merges into the existing VM", /объединяется с существующей записью/.test(note), note.slice(0, 120));
    await saveAndWait(page);
    const all = await registry(page, "lab-web-01");
    step("one record for the VM after guest connection", all.length === 1 && all[0].state === "ok", JSON.stringify(all.map((r) => r.state)));
    await page.goto(`${BASE}/infrastructure/${webId}`);
    await page.waitForSelector("[data-testid=guest-access]");
    step("VM card shows guest OS access", true);
    await page.selectOption("#cls-env", "production");
    await page.selectOption("#cls-crit", "high");
    await page.selectOption("#cls-dc", "internal");
    await page.fill("#cls-owner", "web-team");
    await page.click("text=Подтвердить объект");
    await page.waitForSelector("text=Объект подтверждён");
    step("object classified and confirmed by the admin", true);
    await shot(page, "06-vm-card");
  } catch (e) {
    step("scenario 3 (guest access)", false, e.message);
    await shot(page, "err-3");
  }

  // --- 4. Агент сбора: одноразовый токен, регистрация реальным бинарником, повтор токена отклонён
  try {
    await page.goto(`${BASE}/infrastructure/connect`);
    await page.click("[data-testid=type-linux_server]");
    await page.click("[data-testid=method-collector]");
    await page.click("[data-testid=issue-token]");
    const token = (await page.textContent("[data-testid=enroll-token]")).trim();
    const steps = await page.textContent("[data-testid=install-steps]");
    step("install instructions match the project artifact", steps.includes("./cmd/admintwin-collector") && steps.includes(token), steps.split("\n")[1]);
    const state = path.join(os.tmpdir(), `admintwin-collector-${Date.now()}.json`);
    const out = execFileSync(COLLECTOR, ["enroll", "--server", BASE, "--token", token, "--state", state], { encoding: "utf8" });
    step("collector enrolled with the token", /registered/.test(out), out.trim());
    await page.waitForSelector("[data-testid=registered]", { timeout: 15000 });
    const reg = await page.textContent("[data-testid=registered]");
    step("UI shows node name, agent version and last contact", reg.includes(os.hostname()) && reg.includes("0.1.0"), reg);
    await shot(page, "07-collector-registered");
    let reuse = "";
    try {
      execFileSync(COLLECTOR, ["enroll", "--server", BASE, "--token", token, "--state", state + ".2"], { encoding: "utf8", stdio: "pipe" });
    } catch (e) {
      reuse = String(e.stderr || e.message);
    }
    step("reusing the enrollment token is rejected", /401/.test(reuse), reuse.trim());
    const hb = execFileSync(COLLECTOR, ["run", "--once", "--state", state], { encoding: "utf8" });
    step("collector heartbeat accepted", /heartbeat ok/.test(hb), hb.trim());
  } catch (e) {
    step("scenario 4 (collector)", false, e.message);
    await shot(page, "err-4");
  }

  // --- 5. Из карточки объекта — Linux Admin: диагностика, предложение изменения, результат в истории объекта
  try {
    await page.goto(`${BASE}/infrastructure/${webId}`);
    await page.click("[data-testid=open-in-linux-admin]");
    await page.waitForURL(/\/agents\/linux-admin\?asset=/);
    await page.waitForSelector("[data-testid=ws-selected]");
    const sel = await page.textContent("[data-testid=ws-selected]");
    step("agent tab opens with the server preselected", sel.includes("lab-web-01") && sel.includes("linux.service.status"), sel.slice(0, 80));
    await page.fill("[data-testid=ws-text]", "Проверь, почему не работает php-fpm");
    await page.click("[data-testid=ws-send]");
    await page.waitForSelector("[data-testid=task-result]", { timeout: 60000 });
    const log = await page.textContent("[data-testid=task-log]");
    step("diagnosis ran against the selected object (real SSH tool calls)", /linux\.service\.status/.test(log) && /lab-web-01/.test(log), "");
    step("agent proposed a runbook change through the change chain", /предложено изменение linux\.service\.restart/.test(log), "");
    await shot(page, "08-agent-diagnosis");
    const changeHref = await page.getAttribute("text=открыть изменение", "href");
    await page.click("[data-testid=task-object-link]");
    await page.waitForURL(new RegExp(`/infrastructure/${webId}`));
    await page.waitForSelector("[data-testid=object-history] tbody tr");
    const hist = await page.textContent("[data-testid=object-history]");
    step("task is visible in the object's history (link back from the task)", hist.includes("php-fpm"), "");
    await page.goto(`${BASE}${changeHref}`);
    await page.waitForSelector("[data-testid=before-approval]");
    const before = await page.textContent("[data-testid=before-approval]");
    step("change shows target, operation, expected result and verification", before.includes("lab-web-01") && /php-fpm\.service в состоянии active/.test(before), "");
    await page.waitForFunction(() => ["verified", "failed", "preflight_failed", "closed"].some((s) => document.querySelector("[data-testid=change-status]")?.textContent?.includes(s) || document.body.innerText.includes("проверено")), null, { timeout: 30000 }).catch(() => null);
    const chStatus = (await page.textContent("[data-testid=change-status]").catch(() => "")) || "";
    step("standard change executed by the Gateway with post-check (operator mode policy)", /провер|verified|закрыт|closed/i.test(chStatus), chStatus.trim());
    await shot(page, "09-change-verified");
  } catch (e) {
    step("scenario 5 (agent diagnosis)", false, e.message);
    await shot(page, "err-5");
  }

  // --- 6. Commander: общая задача и «Совместная работа агентов»
  try {
    await page.goto(`${BASE}/agents/ai-commander?asset=${webId}`);
    await page.waitForSelector("[data-testid=ws-text]");
    await page.fill("[data-testid=ws-text]", "Выясни, почему сервис возвращает HTTP 502");
    await page.click("[data-testid=ws-send]");
    await page.waitForSelector("[data-testid=task-result]", { timeout: 90000 });
    const log = await page.textContent("[data-testid=task-log]");
    step("Commander handed subtasks to specialist agents (live events)", /Commander передал работу/.test(log), "");
    await page.click("text=Совместная работа агентов >> nth=-1");
    await page.waitForSelector("[data-testid=subtasks]");
    const agents = await page.$$eval("[data-testid=subtasks] tbody tr", (r) => r.map((x) => x.getAttribute("data-agent")));
    const summary = await page.textContent("[data-testid=commander-summary]");
    step("collaboration shows who got each subtask, objects checked and Commander summary", agents.length >= 2 && summary.length > 10, agents.join(","));
    await shot(page, "10-collaboration");
  } catch (e) {
    step("scenario 6 (commander)", false, e.message);
    await shot(page, "err-6");
  }

  // --- 7. Согласование обязательно: change ждёт решения; автор не может согласовать
  try {
    await page.goto(`${BASE}/changes/new`);
    await page.selectOption("[data-testid=cf-runbook]", "linux.logs.rotate_cleanup");
    await page.selectOption("[data-testid=cf-asset]", APP_LINUX);
    await page.waitForSelector("[data-testid=param-directory]");
    await page.selectOption("[data-testid=param-directory]", "/var/log/nginx");
    await page.fill("[data-testid=cf-reason]", "e2e: medium risk needs approval");
    await page.click("[data-testid=cf-submit]");
    await page.waitForURL(/\/changes\/[0-9a-f-]{36}/);
    await page.waitForSelector("[data-testid=before-approval]");
    const st = await page.textContent("[data-testid=change-status]");
    step("medium-risk operation waits for an approval decision", /ждёт согласования|waiting/i.test(st), st.trim());
    await shot(page, "11-waiting-approval");
  } catch (e) {
    step("scenario 7 (approval)", false, e.message);
    await shot(page, "err-7");
  }

  // --- 8. Права: вне области и чужой tenant — объект не открывается ни ссылкой, ни API
  try {
    const bob = await newPage(browser);
    await devLogin(bob.page, { actor: "bob", roles: ["engineer"], scopes: ["sysadmin"] });
    await bob.page.goto(`${BASE}/infrastructure/${FIREWALL}`);
    const code = await bob.page.getAttribute("[data-problem-code]", "data-problem-code", { timeout: 15000 }).catch(() => null);
    step("engineer outside the network scope gets 'not found' for a firewall link", code === "not-found", code);
    const api = await bob.page.evaluate(async (id) => {
      const id2 = JSON.parse(sessionStorage.getItem("admintwin.dev-identity"));
      const r = await fetch(`/api/v1/assets/${id}`, { headers: { "X-AdminTwin-Tenant": id2.tenantId, "X-AdminTwin-Actor": id2.actorId, "X-AdminTwin-Actor-Kind": "user", "X-AdminTwin-Roles": id2.roles.join(","), "X-AdminTwin-Scopes": id2.scopes.join(",") } });
      return r.status;
    }, FIREWALL);
    step("same object through the API → 404", api === 404, String(api));
    await bob.page.goto(`${BASE}/agents/network-engineer`);
    await bob.page.waitForSelector("[data-testid=no-task-reason]");
    step("Network Engineer tab is read-only for a sysadmin engineer", true);
    await shot(bob.page, "12-no-rights");
    await bob.ctx.close();
    const other = await newPage(browser);
    await devLogin(other.page, { actor: "bella", roles: ["tenant_admin"], tenant: TENANT_B });
    await other.page.goto(`${BASE}/infrastructure/${webId}`);
    const code2 = await other.page.getAttribute("[data-problem-code]", "data-problem-code", { timeout: 15000 }).catch(() => null);
    step("another tenant's admin cannot open the object by direct link", code2 === "not-found", code2);
    await other.page.goto(`${BASE}/agents/linux-admin?asset=${webId}`);
    const code3 = await other.page.getAttribute("[data-problem-code]", "data-problem-code", { timeout: 15000 }).catch(() => null);
    step("…nor through the agent tab link", code3 === "not-found", code3);
    await other.ctx.close();
    const viewer = await newPage(browser);
    await devLogin(viewer.page, { actor: "frank", roles: ["viewer"] });
    await viewer.page.goto(`${BASE}/agents/linux-admin?asset=${webId}`);
    await viewer.page.waitForSelector("[data-testid=no-task-reason]");
    step("viewer sees the agent tab but cannot assign tasks", await viewer.page.isDisabled("[data-testid=ws-send]"));
    await viewer.ctx.close();
  } catch (e) {
    step("scenario 8 (access control)", false, e.message);
  }

  await browser.close();
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (consoleErrors.length) console.log("console errors:\n  " + consoleErrors.slice(0, 10).join("\n  "));
  process.exit(failed.length ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
