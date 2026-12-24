// Run by servers.sh, against its first server. Uses the screens with a keyboard and a mouse, and checks with the commands what really happened.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const { ONE, TWO, ADDRESS, OTHER, TOKEN, FINGERPRINT, DIR, PUPPETEER, SHOTS } = process.env;
const need = createRequire(`${PUPPETEER}/x.js`);
const puppeteer = need("puppeteer-core");
const axe = readFileSync(need.resolve("axe-core/axe.min.js"), "utf8");

let failed = 0;
const ok = (name, good, got = "") => {
  if (!good) failed++;
  console.log(good ? `ok   ${name}` : `FAIL ${name}: ${JSON.stringify(got)}`);
};
const is = (name, got, wanted) => ok(name, JSON.stringify(got) === JSON.stringify(wanted), { got, wanted });
const says = (name, text, wanted) => ok(name, text.includes(wanted), { text: text.slice(0, 900), wanted });
const run = (box, program, args) => JSON.parse(execFileSync("docker", ["exec", box, program, ...args], { encoding: "utf8" }));
const pairs = (params) => Object.entries(params).map(([k, v]) => `${k}=${encodeURIComponent(v)}`);
const whm = (name, params = {}, box = ONE) => {
  const answer = run(box, "whmapi1", ["--output=json", name, ...pairs(params)]);
  if (!answer.metadata.result) throw new Error(`${name}: ${answer.metadata.reason}`);
  return answer.data;
};

// ---- the browser ----
const browser = await puppeteer.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  userDataDir: `${DIR}/chrome`,
  acceptInsecureCerts: true,
  args: ["--no-sandbox", "--no-proxy-server", "--lang=en-US",
    `--host-resolver-rules=MAP one.example.net ${ADDRESS}, MAP two.example.net ${OTHER}`],
});
const page = await browser.newPage();
const trouble = [];
page.on("console", (m) => ["error", "warn"].includes(m.type()) && trouble.push(`${page.url()}: ${m.text()}`));
page.on("pageerror", (e) => trouble.push(`${page.url()}: ${e.message}`));
page.on("request", (r) => !/^(https:\/\/(one|two)\.example\.net:2087\/|data:|about:)/.test(r.url()) && trouble.push(`asks for ${r.url()}`));
page.on("response", (r) => r.status() >= 400 && trouble.push(`${r.status()} ${r.url()}`));
const quiet = (name) => is(`${name}: no errors in the console`, trouble.splice(0), []);
process.on("uncaughtException", async (e) => {
  console.log(`FAIL stopped: ${e.stack}`, trouble, await page.$eval("body", (b) => b.innerText.slice(0, 1500)).catch(() => ""));
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/failed.png` }).catch(() => {});
  process.exit(1);
});
await page.setViewport({ width: 1280, height: 900 });
const settle = (p = page) => p.waitForFunction(() => document.readyState === "complete" && !document.querySelector('[aria-busy="true"], #screen > .wait'), { timeout: 20000 });
const open = async (address) => {
  await page.goto(address, { waitUntil: "load" });
  await settle();
};
/** Finds by role and name, as a screen reader does, in the open dialog if there is one. */
const find = async (role, name) => {
  const inside = (await page.$$("dialog[open]")).at(-1) ?? page;
  return inside.waitForSelector(`::-p-aria([name="${name}"][role="${role}"])`, { timeout: 5000 });
};
const press = async (role, name, again = 3) => {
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
const type = async (label, text) => {
  const box = await find("textbox", label).catch(() => find("spinbutton", label)).catch(() => find("searchbox", label));
  await box.evaluate((e) => (e.value = ""));
  if (text.length > 200) await box.evaluate((e, t) => (e.value = t), text);
  else await box.type(text);
};
const choose = async (label, value) => (await find("combobox", label)).select(value);
const closed = () => page.waitForFunction(() => !document.querySelector("dialog[open]"), { timeout: 20000 });
/** Reads the message about what happened, and closes it as a person would. */
const message = async () => {
  await page.waitForSelector(".message", { timeout: 20000 });
  const said = await page.$eval(".message p", (e) => e.textContent);
  await page.$eval(".message button", (e) => e.click());
  return said;
};
const alertText = async () => {
  await page.waitForFunction(() => [...document.querySelectorAll('[role="alert"]')].some((e) => !e.hidden && e.textContent), { timeout: 20000 });
  return page.$$eval('[role="alert"]', (all) => all.find((e) => !e.hidden && e.textContent).textContent);
};
const text = () => page.$eval("main", (e) => e.innerText);
const rows = (name) => page.$$eval(`table[aria-label="${name}"] tbody tr`, (all) => all.map((r) => r.innerText.replace(/\s+/g, " ")));
const dialog = () => page.$$eval("dialog[open]", (all) => all.at(-1)?.innerText ?? "");
const done = async () => {
  await closed();
  await settle();
};
const go = async (role, name) => {
  await Promise.all([page.waitForNavigation({ waitUntil: "load" }), press(role, name)]);
  await settle();
};
const check = async (label) => (await find("checkbox", label)).click();
/** Presses the button of the section with this title, because several sections have one with the same name. */
const save = async (title) => {
  const part = await page.waitForSelector(`::-p-aria([name="${title}"][role="region"])`);
  await part.$eval("form", (f) => f.requestSubmit());
};
/** Looks at the current screen in all sizes and colours, and with the rules of WCAG 2.1 AA. */
async function inspect(name) {
  await settle();
  is(`${name}: nothing was run or loaded from data`, await page.evaluate(() => [window.pwned ?? null, document.querySelectorAll("img:not(.icon), iframe, main script").length]), [null, 0]);
  const keys = await page.evaluate(() => document.body.innerText.match(/\b(kit|frame|server|groups)\.[a-z-]+(\.[a-z]+)*\b/gi));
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
const section = (name) => console.log(`== ${name}`);
const enter = async (user, service, name = "one", box = ONE) => {
  await page.goto(whm("create_user_session", { user, service, preferred_domain: `${name}.example.net` }, box).url, { waitUntil: "load" });
  await settle();
  return page.url().match(/^https:\/\/[^/]+\/cpsess\d+/)[0];
};


let server = await enter("root", "whostmgrd");

section("Linked servers");
await open(`${server}/linked-servers`);
await inspect("server links empty");
await press("button", "Link a server");
await inspect("server link dialog");
await type("Name", "mail-1");
await type("Host name", "two.example.net");
await type("API token", TOKEN);
await press("button", "Link a server");
says("nobody vouches for it", await alertText(), "certificate");
await press("checkbox", "Accept a certificate that no authority vouches for");
await press("button", "Link a server");
await done();
is("the message", await message(), "Linked mail-1.");
says("it is there", (await rows("Linked servers"))[0], "mail-1 two.example.net Known by its key Mail");
await inspect("server links");
await press("button", "Change mail-1");
await type("User", "root:x");
await press("button", "Save");
says("a wrong user", await alertText(), "user name");
await type("User", "root");
await press("button", "Save");
await done();
is("saved", await message(), "Saved mail-1.");

section("Mail on a linked server");
await open(`${server}/create-account`);
await type("Domain", "vera.example");
await type("Password", "a-long-password-1");
await choose("Mail", "mail-1");
await inspect("server create account with servers");
await press("button", "Create account");
await page.waitForFunction(() => document.querySelector("main").innerText.includes("is ready"), { timeout: 60000 });
is("its mail is there", whm("list_user_child_nodes").payload, [{ alias: "mail-1", type: "Mail", user: "vera" }]);
await open(`${server}/linked-servers`);
says("the list has it", (await rows("Mail of accounts"))[0], "vera mail-1 There");
await inspect("server links with mail");
await press("button", "Unlink mail-1");
await press("button", "Unlink");
says("the link is needed", await alertText(), "vera");
await press("button", "Cancel");
const other = await enter("root", "whostmgrd", "two", TWO);
await open(`${other}/linked-servers`);
says("the other server shows it", (await rows("Mail kept for another server"))[0], "vera vera.example one.example.net");
await inspect("server links kept mail");
server = await enter("root", "whostmgrd");
await open(`${server}/linked-servers`);
await press("button", "Bring back vera");
await press("button", "Bring back");
await page.waitForSelector(".message", { timeout: 60000 });
is("the way back", await message(), "The mail of vera comes back to this server.");
await settle();
is("is really here", whm("list_user_child_nodes").payload, []);
await press("button", "Move an account's mail");
await type("Account", "nobody");
await inspect("server move mail dialog");
await press("button", "Move an account's mail");
ok("an unknown account", (await alertText()).length > 10);
await type("Account", "vera");
await press("button", "Move an account's mail");
await page.waitForSelector(".message", { timeout: 60000 });
is("there again", await message(), "The mail of vera moves to mail-1.");
await settle();
await press("button", "Give up messages vera");
await press("button", "Give up messages");
await done();
says("without the messages", await message(), "without the earlier messages");
whm("removeacct", { user: "vera" });
whm("removeacct", { user: "vera" }, TWO);

section("Server group");
await open(`${server}/server-group`);
await inspect("server group empty");
await press("button", "Add a server");
await type("Host name", "two.example.net");
await type("API token", TOKEN);
await type("Fingerprint of its key (optional)", FINGERPRINT);
await inspect("server group dialog");
await press("button", "Add a server");
await done();
is("the message", await message(), "Saved two.example.net.");
ok("the token is not shown", !(await page.content()).includes(TOKEN));
await inspect("server group");
await press("button", "Send settings two.example.net");
await press("button", "Send settings");
await page.waitForFunction(() => document.querySelector("dialog[open] .note"), { timeout: 20000 });
says("what happened", await dialog(), "two.example.net");
await inspect("server group result");
await press("button", "Close");
await press("button", "Remove two.example.net");
await press("button", "Remove");
await done();
is("gone", Object.keys(whm("list_configclusterservers")), []);

section("Server profile");
await open(`${server}/server-profile`);
says("the active one", await text(), "Active");
await inspect("server profile");
await press("button", "Activate Mail");
await press("checkbox", "Spam filter");
await inspect("server profile choice");
await press("button", "Next");
await page.waitForFunction(() => document.querySelector("dialog[open] li"), { timeout: 20000 });
says("what accounts lose", await dialog(), "Web server: 1 account");
await inspect("server profile question");
await press("button", "Activate");
says("not while servers are linked", await alertText(), "Unlink");
await press("button", "Cancel");

await open(`${server}/linked-servers`);
await press("button", "Unlink mail-1");
await press("checkbox", "End its API token in 24 hours");
await press("button", "Unlink");
await done();
is("unlinked", await message(), "Unlinked mail-1.");
await open(`${server}/server-profile`);
await press("button", "Activate Mail");
await press("button", "Next");
await page.waitForFunction(() => document.querySelector("dialog[open] li"), { timeout: 20000 });
await press("button", "Activate");
await page.waitForSelector(".message", { timeout: 120000 });
is("activated", await message(), "The profile is active.");
is("really", whm("get_current_profile").code, "MAILNODE");
await settle();
await inspect("server profile mail");
await press("button", "Activate Standard");
await press("button", "Next");
await page.waitForFunction(() => /No account/.test(document.querySelector("dialog[open]")?.innerText), { timeout: 20000 });
await press("button", "Activate");
await page.waitForSelector(".message", { timeout: 120000 });
is("and back", [await message(), whm("get_current_profile").code], ["The profile is active.", "STANDARD"]);
quiet("the screens");
await browser.close();
if (failed) process.exit(1);
console.log("all tests of the screens passed");
