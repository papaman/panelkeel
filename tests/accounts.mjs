// Run by accounts.sh. Uses the screens for accounts with a keyboard and a mouse, as root, a reseller and a customer.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const { BIN, DIR, PUPPETEER, SHOTS, ROOT_PW, PW } = process.env;
const need = createRequire(`${PUPPETEER}/x.js`);
const puppeteer = need("puppeteer-core");
const axe = readFileSync(need.resolve("axe-core/axe.min.js"), "utf8");
const CUSTOMER = "https://localhost:2083";
const ADMIN = "https://localhost:2087";

let failed = 0;
const ok = (name, good, got) => {
  if (!good) failed++;
  console.log(good ? `ok   ${name}` : `FAIL ${name}: ${JSON.stringify(got)}`);
};
const is = (name, got, wanted) => ok(name, JSON.stringify(got) === JSON.stringify(wanted), { got, wanted });
const says = (name, text, wanted) => ok(name, text.includes(wanted), { text: text.slice(0, 900), wanted });
const whm = (name, params = {}) => {
  const args = Object.entries(params).map(([k, v]) => `${k}=${v}`);
  const answer = JSON.parse(execFileSync(`${BIN}/whmapi1`, ["--output=json", name, ...args], { encoding: "utf8" }));
  if (!answer.metadata.result) throw new Error(`${name}: ${answer.metadata.reason}`);
  return answer.data;
};
const account = (user) => whm("accountsummary", { user }).acct[0];
const site = (host, path = "/") => execFileSync("curl", ["-s", "--noproxy", "*", "-H", `Host: ${host}`, `http://127.0.0.1${path}`], { encoding: "utf8" });

// ---- the browser ----
const browser = await puppeteer.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  userDataDir: `${DIR}/chrome`,
  acceptInsecureCerts: true,
  args: ["--no-sandbox", "--no-proxy-server", "--lang=en-US",
    // The addresses keep their documented ports.
    "--host-resolver-rules=MAP localhost:2083 127.0.0.1:20833, MAP localhost:2087 127.0.0.1:20873"],
});
const page = await browser.newPage();
const trouble = [];
page.on("console", (m) => ["error", "warn"].includes(m.type()) && trouble.push(m.text()));
page.on("pageerror", (e) => trouble.push(e.message));
page.on("request", (r) => !/^(https:\/\/localhost:208[37]\/|data:|about:)/.test(r.url()) && trouble.push(`asks for ${r.url()}`));
process.on("uncaughtException", async (e) => {
  console.log(`FAIL stopped: ${e.stack}`, trouble, page.url(), await page.$eval("body", (b) => b.innerText.slice(0, 1500)).catch(() => ""));
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/failed.png` }).catch(() => {});
  process.exit(1);
});
await page.setViewport({ width: 1280, height: 900 });
const settle = () => page.waitForFunction(() => document.readyState === "complete" && !document.querySelector('[aria-busy="true"], #screen > .wait'), { timeout: 20000 });
const find = async (role, name) => {
  const inside = (await page.$$("dialog[open]")).at(-1) ?? page;
  const as = (text) => `::-p-aria([name="${text}"][role="${role}"])`;
  return inside.waitForSelector(`${as(name)}, ${as(`${name} (optional)`)}`, { timeout: 5000 });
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
const pick = async (label, value) => (await find("combobox", label)).select(value);
const closed = async () => {
  await page.waitForFunction(() => !document.querySelector("dialog[open]"), { timeout: 60000 });
  await settle();
};
const dialog = () => page.$$eval("dialog[open]", (all) => all.at(-1)?.innerText ?? "");
const text = () => page.$eval("body", (e) => e.innerText);
const told = (wanted) => page.waitForFunction((w) => document.body.innerText.includes(w), { timeout: 20000 }, wanted).then(() => console.log(`ok   it says “${wanted}”`));

/** Looks at the current screen as in screens.mjs: sizes, colours and the rules of WCAG 2.1 AA. */
async function inspect(name) {
  await settle();
  is(`${name}: every text is there`, await page.evaluate(() => document.body.innerText.match(/\b(kit|many|frame|customer|server|groups)\.[a-z-]+(\.[a-z]+)*\b/gi) ?? []), []);
  for (const width of [360, 1280]) {
    await page.setViewport({ width, height: 900 });
    const wide = await page.evaluate(() => document.scrollingElement.scrollWidth - innerWidth);
    ok(`${name}: fits in ${width} pixels`, wide <= 0, wide);
    for (const scheme of ["light", "dark"]) {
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

let start;
async function signIn(address, user, password) {
  await page.deleteCookie(...(await page.cookies()));
  await page.goto(`${address}/`, { waitUntil: "load" });
  await page.type('[name="user"]', user);
  await page.type('[name="pass"]', password);
  await Promise.all([page.waitForNavigation({ waitUntil: "load" }), page.keyboard.press("Enter")]);
  await settle();
  start = page.url().match(/^https:\/\/[^/]+\/cpsess\d+/)[0];
}
const open = async (screen) => {
  await page.goto(`${start}/${screen}`, { waitUntil: "load" });
  await settle();
};
/** One that stops does not keep the others from running. */
async function section(name, work) {
  console.log(`== ${name}`);
  try {
    await work();
  } catch (e) {
    ok(`${name} came to its end`, false, `${e.stack.slice(0, 700)} at ${page.url()}`);
    if (SHOTS) await page.screenshot({ path: `${SHOTS}/failed-${name.replaceAll(" ", "-")}.png` }).catch(() => {});
  }
  is(`${name}: no errors in the console`, trouble.splice(0), []);
}

// ---- root ----
await signIn(ADMIN, "root", ROOT_PW);

await section("Many accounts at once", async () => {
  whm("addpkg", { name: "bigger", quota: 500, bwlimit: 2000 });
  await open("many-accounts");
  await inspect("many accounts");
  await pick("Package", "bigger");
  await press("button", "Change the chosen accounts");
  await told("Choose");
  is("without a choice nothing happens", account("accone").plan, "default");
  await press("checkbox", "accone.example");
  await press("checkbox", "acctwo.example");
  await press("button", "Change the chosen accounts");
  await told("Changed 2.");
  is("two have the package, one does not", ["accone", "acctwo", "accsub"].map((u) => account(u).plan), ["bigger", "bigger", "default"]);
});

await section("Disk limits", async () => {
  await open("disk-limits");
  await inspect("disk limits");
  await press("button", "Change limit accone.example");
  await type("MB of disk space", "750", "spinbutton");
  await press("button", "Save");
  await closed();
  is("the limit is another", account("accone").disklimit, 750);
});

await section("Shell access", async () => {
  await open("shells");
  await inspect("shells");
  await press("checkbox", "accone.example");
  await pick("Shell", "/bin/bash");
  await press("button", "Change shell");
  await told("Changed 1.");
  is("the shell is another", account("accone").shell, "/bin/bash");
});

await section("Demo accounts", async () => {
  await open("demo-accounts");
  await inspect("demo accounts");
  await press("button", "Turn into a demo acctwo.example");
  await inspect("demo dialog");
  await press("button", "Turn into a demo");
  await closed();
  is("it is one", whm("panelkeel_demos").users, ["acctwo"]);
});

await section("Moving to another disk", async () => {
  await open("home-folders");
  await inspect("home folders");
  await press("button", "Move accone.example");
  await inspect("move dialog");
  await press("button", "Move");
  await closed();
  await told("The files of accone are now in /home2/accone.");
  says("its website is there", site("accone.example"), "mine");
});

await section("New names", async () => {
  await open("account?user=accsub");
  await inspect("account");
  await type("Main domain", "accnew.example");
  await type("User name", "accone");
  await press("button", "Change names");
  await page.waitForSelector('main [role="alert"]:not([hidden])', { timeout: 20000 });
  says("a name that exists is refused", await page.$eval('main [role="alert"]:not([hidden])', (e) => e.innerText), "in use");
  await type("User name", "accnew");
  await press("button", "Change names");
  await told("The home directory is /home/accnew now.");
  await inspect("new names");
  says("both names are changed", account("accnew").domain, "accnew.example");
  await press("link", "To the account");
  await settle();
  says("the link leads to the account", await text(), "accnew.example");
  whm("modifyacct", { user: "accnew", newuser: "accsub", domain: "accsub.example" });
});

await section("News", async () => {
  await open("news");
  await type("For customers", "Work on <b>Sunday</b>.\nFrom 2 to 3.");
  await type("For resellers", "New prices.");
  await press("button", "Save");
  await told("Saved the news.");
  await inspect("news");
});

await section("The look", async () => {
  const svg = (color) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 40"><rect width="120" height="40" rx="6" fill="${color}"/></svg>`;
  writeFileSync(`${DIR}/dark.svg`, svg("#ffcc00"));
  writeFileSync(`${DIR}/bad.svg`, '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
  await open("look");
  await type("Colour of the menu", "#7a1f3d");
  await type("Colour of links and buttons", "#ffee00");
  await (await page.$('input[name="forDarkBackground"]')).uploadFile(`${DIR}/dark.svg`);
  await type("What the logo says", "Good Hosting");
  await type("Address of your help", "https://help.example/");
  await press("button", "Save");
  await told("Saved. Customers see it");
  await type("Name", "Good Hosting & Co");
  await type("Web address", "https://good.example/");
  await (await page.$$('::-p-aria([name="Save"][role="button"])')).at(-1).click();
  await told("Saved the contact.");
  await inspect("look");
  is("the sample is a picture", await page.$eval("img.sample", (i) => i.complete && i.naturalWidth > 0), true);
});

await section("Pages of closed websites", async () => {
  await open("closed-pages");
  await inspect("closed pages");
  await type("HTML of “Suspended”", "<h1>Closed by [% contact.name %]</h1>");
  await (await page.$$('::-p-aria([name="Save"][role="button"])')).at(1).click();
  await told("Saved the page “Suspended”.");
  await press("link", "See the page Suspended");
  await page.waitForFunction(() => document.body?.innerText.includes("Closed by"), { timeout: 8000 });
  says("it is shown as visitors see it", await text(), "Closed by Good Hosting & Co");
  await open("closed-pages");
  await press("button", "Back to the original Suspended");
  await press("button", "Back to the original");
  await closed();
  is("the original is back", whm("panelkeel_notices").notices.find((n) => n.notice === "suspended").original, true);
});

await section("Traffic", async () => {
  whm("limitbw", { user: "accone", bwlimit: 1234 });
  await open("bandwidth");
  await inspect("traffic");
  await press("button", "Use the package's accone.example");
  await told("Changed 1.");
  is("the limit is the package's", whm("showbw").acct.find((a) => a.user === "accone").limit / 1048576, 2000);
});

await section("Domains and logs", async () => {
  await open("domains");
  await inspect("all domains");
  says("the folder of a website", await text(), "/home2/accone/public_html");
  await open("log-downloads");
  await inspect("logs");
  const log = await page.evaluate(async () => {
    const link = [...document.querySelectorAll("main a")].find((a) => a.innerText.includes("Visitors") && a.textContent.includes("accone.example"));
    const answer = await fetch(link.href);
    return new Response(answer.body.pipeThrough(new DecompressionStream("gzip"))).text();
  });
  says("a log arrives", log, "GET /");
});

await section("Letters", async () => {
  await open("letters");
  await type("Name of the sender", "Good Hosting");
  await type("Address of the sender", "help@accone.example");
  await type("Subject", "Hello");
  await type("Text", "We move on Sunday.");
  await press("button", "See who gets it");
  await page.waitForSelector("dialog[open]");
  says("who gets it", await dialog(), "sub@accone.example");
  says("who has no address", await dialog(), "None, so no message");
  await inspect("letters");
  await press("button", "Send");
  await closed();
  await told("The mail server took");
});

await section("Privilege lists", async () => {
  await open("privilege-lists");
  await inspect("privilege lists");
  await press("button", "Create list");
  await type("List", "small");
  await inspect("privilege list dialog");
  await (await find("checkbox", "list-accts").catch(() => page.$('dialog[open] input[name="list-accts"], dialog[open] input[type="checkbox"]'))).click();
  await press("button", "Save");
  await closed();
  says("the list is there", await text(), "small");
});

await section("A new password at the next sign-in", async () => {
  await open("forced-passwords");
  await inspect("forced passwords");
  await press("checkbox", "accone.example");
  await press("button", "Ask for a new password");
  await told("The next sign-in asks for a new password: accone.");
});

await section("Root's password", async () => {
  await open("root-password");
  await inspect("root password");
  await type("New password", "only-for-this-panel-7");
  await press("checkbox", "I have saved the new password");
  await press("button", "Change password");
  await told("Every other session of root in this panel is signed out.");
  await open("");
  says("this session goes on", await text(), "Accounts");
});

// ---- customers ----
await section("A demo", async () => {
  await signIn(CUSTOMER, "acctwo", "second-long-pass-2");
  says("it says what it is", await text(), "This is a demo.");
  says("the news, as text", await text(), "Work on <b>Sunday</b>.");
  says("the contact", await text(), "Good Hosting & Co");
  is("the logo", await page.$eval("img.logo", (i) => [i.alt, i.complete && i.naturalWidth > 0]), ["Good Hosting", true]);
  is("the help", await page.$$eval("a", (all) => all.filter((a) => a.href === "https://help.example/").length > 0), true);
  await inspect("customer with a look");
});

await section("A forced change", async () => {
  await signIn(CUSTOMER, "accone", PW);
  says("the first page is that for the password", page.url(), "/password");
  ok("nothing else is on it", !(await text()).includes("Where you are signed in"), await text());
  await inspect("forced change");
  await open("files");
  says("and every other page leads there", page.url(), "/password");
  trouble.splice(0);
  await type("Current password", PW);
  await type("New password", "third-long-pass-3");
  await press("button", "Change the password");
  await told("The password is changed");
  await signIn(CUSTOMER, "accone", "third-long-pass-3");
  await open("files");
  says("then all is open", page.url(), "/files");
  trouble.splice(0);
});

await section("A reseller", async () => {
  await signIn(ADMIN, "accres", PW);
  says("the news for resellers", await text(), "New prices.");
  await open("demo-accounts");
  says("only their own customers", await text(), "accsub");
  ok("and no others", !(await text()).includes("accone"), await text());
  await open("root-password");
  ok("root's password is out of reach", !(await page.$('[name="password"]')), page.url());
});

await browser.close();
process.exit(failed ? 1 : 0);
