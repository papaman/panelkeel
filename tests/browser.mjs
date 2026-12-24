// What a script that uses screens in a real browser needs: a browser, and hands and eyes that find things as a screen reader does.
// `USER` is the account that `uapi` works as.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const { BIN, DIR, PUPPETEER, SHOTS, USER } = process.env;
const need = createRequire(`${PUPPETEER}/x.js`);
const puppeteer = need("puppeteer-core");
const axe = readFileSync(need.resolve("axe-core/axe.min.js"), "utf8");

let failed = 0;
/** Ends the script with what it found. */
export const finish = async () => {
  await browser.close();
  process.exit(failed ? 1 : 0);
};
export const ok = (name, good, got = "") => {
  if (!good) failed++;
  console.log(good ? `ok   ${name}` : `FAIL ${name}: ${JSON.stringify(got)}`);
};
export const is = (name, got, wanted) => ok(name, JSON.stringify(got) === JSON.stringify(wanted), { got, wanted });
export const says = (name, text, wanted) => ok(name, text.includes(wanted), { text: text.slice(0, 900), wanted });
export const run = (program, args) => JSON.parse(execFileSync(`${BIN}/${program}`, args, { encoding: "utf8" }));
export const pairs = (params) => Object.entries(params).map(([k, v]) => `${k}=${encodeURIComponent(v)}`);
export const whm = (name, params = {}) => {
  const answer = run("whmapi1", ["--output=json", name, ...pairs(params)]);
  if (!answer.metadata.result) throw new Error(`${name}: ${answer.metadata.reason}`);
  return answer.data;
};
export const uapi = (name, params = {}) => run("uapi", [`--user=${USER}`, "--output=json", ...name.split("/"), ...pairs(params)]).result.data;

// ---- the browser ----
export const browser = await puppeteer.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  userDataDir: `${DIR}/chrome`,
  acceptInsecureCerts: true,
  args: ["--no-sandbox", "--no-proxy-server", "--lang=en-US",
    "--host-resolver-rules=MAP localhost:2083 127.0.0.1:20834, MAP localhost:2087 127.0.0.1:20874"],
});
export const page = await browser.newPage();
export const trouble = [];
page.on("console", (m) => ["error", "warn"].includes(m.type()) && trouble.push(`${page.url()}: ${m.text()}`));
page.on("pageerror", (e) => trouble.push(`${page.url()}: ${e.message}`));
page.on("request", (r) => !/^(https:\/\/localhost:208[37]\/|data:|about:)/.test(r.url()) && trouble.push(`asks for ${r.url()}`));
page.on("response", (r) => r.status() >= 400 && trouble.push(`${r.status()} ${r.url()}`));
export const quiet = (name) => is(`${name}: no errors in the console`, trouble.splice(0), []);
process.on("uncaughtException", async (e) => {
  console.log(`FAIL stopped: ${e.stack}`, trouble, await page.$eval("body", (b) => b.innerText.slice(0, 1500)).catch(() => ""));
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/failed.png` }).catch(() => {});
  process.exit(1);
});
await page.setViewport({ width: 1280, height: 900 });
export const settle = (p = page) => p.waitForFunction(() => document.readyState === "complete" && !document.querySelector('[aria-busy="true"], #screen > .wait'), { timeout: 20000 });
export const open = async (address) => {
  await page.goto(address, { waitUntil: "load" });
  await settle();
};
/** Finds by role and name, as a screen reader does, in the open dialog if there is one. */
export const find = async (role, name) => {
  const inside = (await page.$$("dialog[open]")).at(-1) ?? page;
  return inside.waitForSelector(`::-p-aria([name="${name}"][role="${role}"])`, { timeout: 5000 });
};
export const press = async (role, name, again = 3) => {
  const found = await find(role, name);
  await found.evaluate((e) => e.scrollIntoView({ block: "center" }));
  try {
    await found.click();
  } catch (e) {
    // The page may have drawn it anew since it was found.
    if (!again || !/not clickable|detached/.test(e.message)) throw e;
    await new Promise((next) => setTimeout(next, 200));
    await press(role, name, again - 1);
  }
};
export const type = async (label, text) => {
  // A text field with suggestions has the last of these roles.
  const box = await find("textbox", label).catch(() => find("spinbutton", label)).catch(() => find("searchbox", label)).catch(() => find("combobox", label));
  await box.evaluate((e) => (e.value = ""));
  if (text.length > 200) await box.evaluate((e, t) => (e.value = t), text);
  else await box.type(text);
};
export const choose = async (label, value) => (await find("combobox", label)).select(value);
export const closed = () => page.waitForFunction(() => !document.querySelector("dialog[open]"), { timeout: 20000 });
/** Reads the message about what happened, and closes it as a person would. */
export const message = async () => {
  await page.waitForSelector(".message", { timeout: 20000 });
  const said = await page.$eval(".message p", (e) => e.textContent);
  await page.$eval(".message button", (e) => e.click());
  return said;
};
export const alertText = async () => {
  await page.waitForFunction(() => [...document.querySelectorAll('[role="alert"]')].some((e) => !e.hidden && e.textContent), { timeout: 20000 });
  return page.$$eval('[role="alert"]', (all) => all.find((e) => !e.hidden && e.textContent).textContent);
};
export const text = () => page.$eval("main", (e) => e.innerText);
export const rows = (name) => page.$$eval(`table[aria-label="${name}"] tbody tr`, (all) => all.map((r) => r.innerText.replace(/\s+/g, " ")));
export const dialog = () => page.$$eval("dialog[open]", (all) => all.at(-1)?.innerText ?? "");
export const done = async () => {
  await closed();
  await settle();
};
export const go = async (role, name) => {
  await Promise.all([page.waitForNavigation({ waitUntil: "load" }), press(role, name)]);
  await settle();
};
export const check = async (label) => (await find("checkbox", label)).click();
/** Presses the button of the section with this title, because several sections have one with the same name. */
export const save = async (title) => {
  const part = await page.waitForSelector(`::-p-aria([name="${title}"][role="region"])`);
  await part.$eval("form", (f) => f.requestSubmit());
};
/** Looks at the current screen in all sizes and colours, and with the rules of WCAG 2.1 AA. */
export async function inspect(name) {
  await settle();
  is(`${name}: nothing was run or loaded from data`, await page.evaluate(() => [window.pwned ?? null, document.querySelectorAll("img:not(.icon), iframe, main script").length]), [null, 0]);
  const keys = await page.evaluate(() => document.body.innerText.match(/\b(?!server\.example\.com)(kit|frame|customer)\.[a-z-]+(\.[a-z]+)*\b/gi));
  is(`${name}: every text is there`, keys, null);
  is(`${name}: checkboxes stand beside their labels`, await page.$$eval(".check input", (all) => all.filter((e) => e.offsetWidth > 24).length), 0);
  for (const width of [360, 390, 1024, 1180, 1280]) {
    await page.setViewport({ width, height: 900 });
    const wide = await page.evaluate(() => document.scrollingElement.scrollWidth - innerWidth);
    ok(`${name}: fits in ${width} pixels`, wide <= 0, wide);
    for (const scheme of ["light", "dark"]) {
      if (![390, 1280].includes(width)) continue;
      await page.emulateMediaFeatures([{ name: "prefers-color-scheme", value: scheme }, { name: "prefers-reduced-motion", value: "reduce" }]);
      // Colours that are still changing would be measured half way.
      await page.evaluate(() => Promise.all(document.getAnimations().map((a) => a.finished.catch(() => {}))));
      if (SHOTS) {
        mkdirSync(SHOTS, { recursive: true });
        await page.screenshot({ path: `${SHOTS}/${name.replaceAll(" ", "-")}-${width}-${scheme}.png`, fullPage: !(await page.$("dialog[open]")) });
      }
      // In a world of its own, so that the page's rules do not stop the checker.
      const world = await page.mainFrame().isolatedRealm();
      await world.evaluate(axe);
      const problems = await world.evaluate(async () => {
        const result = await window.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"], resultTypes: ["violations"] });
        return result.violations.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => n.html.slice(0, 120)).join(" | ")}`);
      });
      is(`${name}: WCAG rules, ${width}, ${scheme}`, problems, []);
    }
  }
  await page.setViewport({ width: 1280, height: 900 });
  await page.emulateMediaFeatures([]);
}
export const section = (name) => console.log(`== ${name}`);
/** Signs a customer in, and gives the address of the area with its security token. */
export async function signIn(user, password) {
  await page.goto("https://localhost:2083/", { waitUntil: "load" });
  await page.type("#user", user);
  await page.type("#pass", password);
  await Promise.all([page.waitForNavigation(), page.keyboard.press("Enter")]);
  await settle();
  return page.url().replace(/\/$/, "");
}
