// Run by transfer.sh, in the network of the server "new". Moves accounts with a keyboard and a mouse.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";

const { DIR, PUPPETEER, SHOTS, NEW, ROOT_PW, BEN_PW, KEY } = process.env;
const need = createRequire(`${PUPPETEER}/x.js`);
const puppeteer = need("puppeteer-core");
const axe = readFileSync(need.resolve("axe-core/axe.min.js"), "utf8");
const SERVER = "https://localhost:2087";

let failed = 0;
const ok = (name, good, got) => {
  if (!good) failed++;
  console.log(good ? `ok   ${name}` : `FAIL ${name}: ${JSON.stringify(got)}`);
};
const is = (name, got, wanted) => ok(name, JSON.stringify(got) === JSON.stringify(wanted), { got, wanted });
const says = (name, text, wanted) => ok(name, text.includes(wanted), { text: text.slice(0, 900), wanted });
const whm = (name, params = {}) => {
  const args = Object.entries(params).map(([k, v]) => `${k}=${encodeURIComponent(v)}`);
  const answer = JSON.parse(execFileSync("nsenter", ["--target", NEW, "--mount", "--pid", "--net", "--uts", "--ipc", "--root", "--wdns=/", "/bin/bash", "-c",
    '. /opt/panelkeel/env; exec /opt/panelkeel/whmapi1 --output=json "$@"', "_", name, ...args], { encoding: "utf8" }));
  if (!answer.metadata.result) throw new Error(`${name}: ${answer.metadata.reason}`);
  return answer.data;
};
const accounts = () => whm("listaccts").acct.map((a) => a.user).sort();

// ---- the browser ----
const browser = await puppeteer.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  userDataDir: `${DIR}/chrome`,
  acceptInsecureCerts: true,
  args: ["--no-sandbox", "--no-proxy-server", "--lang=en-US"],
});
const page = await browser.newPage();
const trouble = [];
page.on("console", (m) => ["error", "warn"].includes(m.type()) && trouble.push(m.text()));
page.on("pageerror", (e) => trouble.push(e.message));
page.on("request", (r) => !/^(https:\/\/localhost:2087\/|data:|about:)/.test(r.url()) && trouble.push(`asks for ${r.url()}`));
const quiet = (name) => is(`${name}: no errors in the console`, trouble.splice(0), []);
process.on("uncaughtException", async (e) => {
  console.log(`FAIL stopped: ${e.stack}`, trouble, await page.$eval("body", (b) => b.innerText.slice(0, 1500)).catch(() => ""));
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/failed.png` }).catch(() => {});
  process.exit(1);
});
await page.setViewport({ width: 1280, height: 900 });
const settle = () => page.waitForFunction(() => document.readyState === "complete" && !document.querySelector('[aria-busy="true"], #screen > .wait'), { timeout: 20000 });
const find = async (role, name) => {
  const inside = (await page.$$("dialog[open]")).at(-1) ?? page;
  return inside.waitForSelector(`::-p-aria([name="${name}"][role="${role}"])`, { timeout: 8000 });
};
const press = async (role, name) => {
  const found = await find(role, name);
  await found.evaluate((e) => e.scrollIntoView({ block: "center" }));
  await found.click();
};
const type = async (label, text, role = "textbox") => {
  const box = await find(role, label);
  await box.evaluate((e) => (e.value = ""));
  await box.type(text);
};
const closed = async () => {
  await page.waitForFunction(() => !document.querySelector("dialog[open]"), { timeout: 20000 });
  await settle();
};
const dialog = () => page.$$eval("dialog[open]", (all) => all.at(-1)?.innerText ?? "");
const inDialog = (wanted) => page.waitForFunction((w) => [...document.querySelectorAll("dialog[open]")].at(-1)?.innerText.includes(w), { timeout: 20000 }, wanted);
const text = () => page.$eval("main", (e) => e.innerText);
const onScreen = (wanted, seconds = 60) => page.waitForFunction((w) => document.querySelector("main")?.innerText.includes(w), { timeout: seconds * 1000 }, wanted);

/** Looks at the current screen as in screens.mjs: sizes, colours and the rules of WCAG 2.1 AA. */
async function inspect(name) {
  is(`${name}: every text is there`, await page.evaluate(() => document.body.innerText.match(/\b(kit|frame|customer|server|groups)\.[a-z-]+(\.[a-z]+)*\b/gi)?.filter((k) => !/^server\d*\.example/.test(k)) ?? []), []);
  for (const width of [360, 1024, 1280]) {
    await page.setViewport({ width, height: 900 });
    const wide = await page.evaluate(() => document.scrollingElement.scrollWidth - innerWidth);
    ok(`${name}: fits in ${width} pixels`, wide <= 0, wide);
    for (const scheme of width === 1024 ? [] : ["light", "dark"]) {
      await page.emulateMediaFeatures([{ name: "prefers-color-scheme", value: scheme }, { name: "prefers-reduced-motion", value: "reduce" }]);
      await page.evaluate(() => Promise.all(document.getAnimations().map((a) => a.finished.catch(() => {}))));
      if (SHOTS) {
        mkdirSync(SHOTS, { recursive: true });
        await page.screenshot({ path: `${SHOTS}/${name.replaceAll(" ", "-")}-${width}-${scheme}.png`, fullPage: !(await page.$("dialog[open]")) });
      }
      const world = await page.mainFrame().isolatedRealm();
      await world.evaluate(axe);
      is(`${name}: WCAG rules, ${width}, ${scheme}`, await world.evaluate(async () =>
        (await window.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"], resultTypes: ["violations"] })).violations
          .map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => n.html.slice(0, 160)).join(" | ")}`)), []);
    }
  }
  await page.setViewport({ width: 1280, height: 900 });
  await page.emulateMediaFeatures([]);
}

// ---- the scenario ----
const { url } = whm("create_user_session", { user: "root", service: "whostmgrd", preferred_domain: "localhost" });
await page.goto(url, { waitUntil: "load" });
await settle();
const server = page.url().replace(/\/$/, "");
await page.goto(`${server}/transfers`, { waitUntil: "load" });
await settle();
says("this server shows its own fingerprint", await text(), whm("panelkeel_transfer_fingerprint").fingerprint);
await inspect("transfers");

await press("button", "Sign in as administrator");
await inspect("transfer sign-in dialog");
await type("Address of the other server", "old.example");
await type("Password or token", "wrong");
await press("button", "Continue");
await inDialog("It is the same");
says("the fingerprint is shown before the login is sent", await dialog(), KEY);
await inspect("transfer fingerprint dialog");
await press("button", "It is the same");
await inDialog("refused the login");
ok("a wrong password is told in the dialog", true);
await page.keyboard.press("Escape");
await closed();
trouble.length = 0;
await press("button", "Sign in as administrator");
await type("Address of the other server", "old.example");
await type("Password or token", ROOT_PW);
await press("button", "Continue");
await inDialog("It is the same");
await Promise.all([page.waitForNavigation({ waitUntil: "load" }), press("button", "It is the same")]);
await settle();
await onScreen("tfanna.example");
await inspect("transfer choose accounts");
await press("button", "Move the chosen accounts");
await onScreen("Choose at least one account");
ok("nothing is moved without a choice", accounts().length === 0, accounts());
for (const user of ["tfanna", "tfben"]) await press("checkbox", `Move ${user}`);
await press("button", "Move the chosen accounts");
await onScreen("Being ");
ok("it is seen at work", true);
await onScreen("Complete", 90);
await settle();
is("both are here", accounts(), ["tfanna", "tfben"]);
await onScreen("The user name is taken.");
ok("and cannot be moved again", !(await page.$('::-p-aria([name="Move tfanna"][role="checkbox"])')));
await inspect("transfer complete");
await press("button", "Details tfanna");
await inDialog("tfanna");
await inspect("transfer details");
await page.keyboard.press("Escape");
await closed();
await press("button", "Log tfanna");
await inDialog("Transfer of tfanna");
await page.waitForFunction(() => [...document.querySelectorAll("dialog[open]")].at(-1).innerText.length > 200, { timeout: 10000 });
says("the log tells what was done", await dialog(), "tfanna");
await page.keyboard.press("Escape");
await closed();

await press("button", "Send visitors here tfanna");
await press("button", "Send visitors here");
await onScreen("The DNS records at the other server lead here.");
ok("visitors are sent here", true);
await press("button", "Send visitors back tfanna");
await page.waitForFunction(() => !document.querySelector("main").innerText.includes("The DNS records at the other server lead here."), { timeout: 20000 });
ok("and back", true);
await press("button", "Take back tfben");
await inspect("transfer take back dialog");
await page.keyboard.type("tfben");
await press("button", "Take back");
await onScreen("Taken back");
is("an account is taken back", accounts(), ["tfanna"]);
await settle();

await press("button", "Move under another name tfcarl");
await type("User name here", "tfnew");
await press("button", "Move");
await onScreen("Account, here tfnew");
for (let i = 0; i < 60 && !accounts().includes("tfnew"); i++) await new Promise((r) => setTimeout(r, 500));
await onScreen("Complete", 60);
is("an account gets another name", accounts(), ["tfanna", "tfnew"]);

await press("link", "All transfers");
await onScreen("Sign in as one account");
await settle();
await press("button", "Sign in as one account");
await type("Address of the other server", "old.example");
await type("User name of the account", "tfben");
await type("Password of the account", BEN_PW);
await press("button", "Continue");
await inDialog("It is the same");
await Promise.all([page.waitForNavigation({ waitUntil: "load" }), press("button", "It is the same")]);
await settle();
await press("button", "Start");
await onScreen("Moved and checked", 60);
is("one account moves with its own login", accounts(), ["tfanna", "tfben", "tfnew"]);
quiet("moving accounts");
await browser.close();
process.exit(failed ? 1 : 0);
