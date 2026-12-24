// Run by mail-screens.sh. Uses the screens with a keyboard and a mouse, and checks with the commands what really happened.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

// PART=customer or PART=administrator runs only that half.
const { BIN, DIR, PUPPETEER, SHOTS, PART } = process.env;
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
const run = (program, args) => JSON.parse(execFileSync(`${BIN}/${program}`, args, { encoding: "utf8" }));
const pairs = (params) => Object.entries(params).map(([k, v]) => `${k}=${encodeURIComponent(v)}`);
const whm = (name, params = {}) => {
  const answer = run("whmapi1", ["--output=json", name, ...pairs(params)]);
  if (!answer.metadata.result) throw new Error(`${name}: ${answer.metadata.reason}`);
  return answer.data;
};
const uapi = (name, params = {}) => run("uapi", ["--user=msone", "--output=json", ...name.split("/"), ...pairs(params)]).result.data;

// ---- the browser ----
const browser = await puppeteer.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  userDataDir: `${DIR}/chrome`,
  acceptInsecureCerts: true,
  args: ["--no-sandbox", "--no-proxy-server", "--lang=en-US",
    "--host-resolver-rules=MAP localhost:2083 127.0.0.1:20833, MAP localhost:2087 127.0.0.1:20873"],
});
const page = await browser.newPage();
const trouble = [];
page.on("console", (m) => ["error", "warn"].includes(m.type()) && trouble.push(`${page.url()}: ${m.text()}`));
page.on("pageerror", (e) => trouble.push(`${page.url()}: ${e.message}`));
page.on("request", (r) => !/^(https:\/\/localhost:208[37]\/|data:|about:)/.test(r.url()) && trouble.push(`asks for ${r.url()}`));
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
  const keys = await page.evaluate(() => document.body.innerText.match(/\b(?!server\.example\.com)(kit|frame|email|deliveries|mailoptions|zones|dnssec|tokens|certificates|customer|server|groups)\.[a-z-]+(\.[a-z]+)*\b/gi));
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
const enter = async (user, service) => {
  await page.goto(whm("create_user_session", { user, service, preferred_domain: "localhost" }).url, { waitUntil: "load" });
  await settle();
  return page.url().match(/^https:\/\/[^/]+\/cpsess\d+/)[0];
};

// ---- a customer ----
async function asCustomer() {
  section("Deliveries");
  const customer = await enter("msone", "cpaneld");
  await open(`${customer}/mail-delivery`);
  says("what a server said no to", (await rows("Deliveries")).join("\n"), "refused@far.example Failed");
  says("what waits", (await rows("Deliveries")).join("\n"), "later@far.example Tried, will try again");
  ok("nothing of the other account", !(await text()).includes("secret@far.example"));
  await inspect("customer mail delivery");
  await type("To (optional)", "refused@");
  await choose("Result", "failure");
  await go("button", "Search deliveries");
  is("the search finds only those", [...new Set((await rows("Deliveries")).map((r) => /refused@far.example Failed/.test(r)))], [true]);
  await (await page.$$("tbody button"))[0].click();
  await page.waitForSelector("dialog[open] pre");
  says("with the reason", await dialog(), "nobody here");
  says("and the sender", await dialog(), "info@msone.example");
  await inspect("customer mail delivery details");
  await press("button", "Close");
  await closed();
  await type("Address", "fw@msone.example");
  await press("button", "Show the way");
  await page.waitForFunction(() => document.querySelector("main").innerText.includes("Mail for fw@msone.example"));
  says("where a forwarder leads", await text(), "x@far.example");
  await inspect("customer way of an address");
  await type("Address", "x y");
  await press("button", "Show the way");
  ok("a false address is explained", (await alertText()).length > 10);
  await open(`${customer}/mail-delivery?recipient=%3Cimg%20src%3Dx%20onerror%3Dwindow.pwned%3D1%3E&span=nonsense&kind=x`);
  await inspect("customer mail delivery without a result");
  quiet("deliveries");

  section("Archives");
  await open(`${customer}/mail-archives`);
  await inspect("customer mail archives");
  await press("button", "Change msone.example");
  await type("Incoming mail (optional)", "30");
  await type("Outgoing mail (optional)", "0");
  await inspect("customer mail archive dialog");
  await press("button", "Save");
  await done();
  says("it is said", await message(), "msone.example was changed");
  const kept = () => uapi("Email/get_archiving_configuration")[0];
  is("days and for ever", [kept().archive_incoming_retain_days, kept().archive_outgoing_retain_days], ["30", "0"]);
  says("and shown", (await rows("Domains"))[0], "30 days For ever");
  await press("button", "Change msone.example");
  await type("Incoming mail (optional)", "");
  await press("button", "Save");
  await done();
  is("ended", [kept().archive_incoming, kept().archive_outgoing], [0, 1]);
  await press("button", "Change New domains");
  await type("Outgoing mail (optional)", "7");
  await press("button", "Save");
  await done();
  is("for new domains", uapi("Email/get_archiving_default_configuration").slice(0, 2).map((d) => d.enabled), [0, 1]);
  quiet("archives");

  section("Import addresses");
  await open(`${customer}/import-addresses`);
  await inspect("customer import");
  const file = `${DIR}/list.csv`;
  writeFileSync(file, '\uFEFFMail;Password;Quota\r\n"anna@msone.example";"tall-ship ""7"";sails";25\r\nberta;tall-ship-8;\r\nx@mstwo.example;tall-ship-9;1\r\nanna@msone.example;tall-ship-1;1\r\n<img src=x onerror=window.pwned=1>;a;1\r\ncarl;;1\r\n');
  await (await page.$('input[type="file"]')).uploadFile(file);
  await check("The first line has the names of the columns");
  await press("button", "Next");
  await page.waitForFunction(() => document.querySelector("main").innerText.includes("Which column is what?"));
  says("the lines are counted", await text(), "6 lines were read.");
  is("the columns are recognised", await page.$$eval("main select", (all) => all.map((s) => s.value)), ["0", "1", "2", "msone.example"]);
  await inspect("customer import columns");
  await press("button", "Next");
  await page.waitForSelector('table[aria-label="Check and create"]');
  await settle();
  const preview = (await rows("Check and create")).join("\n");
  for (const wanted of ["The domain is not one of yours.", "The address is there twice.", "This is not an address.", "There is no password."]) says("said before", preview, wanted);
  ok("no password is shown", !preview.includes("tall-ship"));
  await inspect("customer import preview");
  await press("button", "Create 2 addresses");
  says("the result", await message(), "2 of 2 were created.");
  const boxes = uapi("Email/list_pops_with_disk").filter((b) => b.email.includes("@"));
  is("with the size of the table", boxes.find((b) => b.email === "anna@msone.example")?._diskquota, 25 * 1048576);
  is("and its password", uapi("Email/verify_password", { email: "anna@msone.example", password: 'tall-ship "7";sails' }), 1);
  ok("the other too", boxes.some((b) => b.email === "berta@msone.example"));
  await press("button", "Start again");
  await choose("What do you want to create?", "forwarders");
  await type("Or paste the lines here (optional)", "one,x@out.example\ntwo,not an address\n");
  await press("button", "Next");
  await page.waitForFunction(() => document.querySelector("main").innerText.includes("Which column is what?"));
  await press("button", "Next");
  await press("button", "Create 2 addresses");
  says("what the server refuses", await message(), "1 of 2 were created.");
  ok("the list says why", /two@msone.example.*Not created/.test((await rows("Check and create")).join("\n")), await rows("Check and create"));
  ok("a forwarder is there", uapi("Email/list_forwarders", { domain: "msone.example" }).some((f) => f.dest === "one@msone.example" && f.forward === "x@out.example"));
  quiet("import");

}

// ---- the administrator ----
async function asAdministrator() {
  section("Mail server");
  const server = await enter("root", "whostmgrd");
  await open(`${server}/mail-server`);
  await inspect("server mail server");
  await type("Largest message, in MB", "25");
  await save("Limits");
  says("saved", await message(), "were saved");
  await settle();
  const option = (key) => whm("panelkeel_mail_server_options").options.find((o) => o.key === key).value;
  is("the mail server has it", option("message_size_mb"), "25");
  says("really", execFileSync("exim4", ["-bP", "message_size_limit"], { encoding: "utf8" }), "25M");
  await type("Addresses and networks that may not connect (optional)", "192.0.2.0/24\nnonsense");
  await save("Connections");
  says("a false network is refused", await alertText(), "nonsense");
  await type("Addresses and networks that may not connect (optional)", "192.0.2.0/24\n2001:db8::1");
  await save("Connections");
  await message();
  await settle();
  is("two networks", option("blocked_hosts").split(" ").length, 2);
  await type("Server that sends the mail of this one (optional)", "relay.example");
  await type("User name there (optional)", "us");
  const secret = await page.$('input[name="relay_password"]');
  await secret.type("relay-secret-1");
  await save("Send through another server");
  await message();
  await settle();
  says("a password is known, and not shown", await text(), "A password is stored.");
  is("also not in the page", await page.$eval('input[name="relay_password"]', (e) => e.value), "");
  await press("button", "Show the files");
  await page.waitForSelector("dialog[open] details");
  ok("nor in the files", !(await page.$eval("dialog[open]", (e) => e.textContent)).includes("relay-secret-1"));
  await press("button", "Close");
  await closed();
  await press("button", "Check and repair");
  await press("button", "Check and repair");
  says("nothing to repair", await message(), "in order");
  await done();
  await check("Only the mail server may connect to port 25 elsewhere");
  await save("Direct connections to other mail servers");
  await message();
  await settle();
  is("accounts may connect", whm("get_tweaksetting", { module: "Mail", key: "smtpmailgidonly" }).tweaksetting.value, "0");
  whm("set_tweaksetting", { module: "Mail", key: "smtpmailgidonly", value: 1 });
  await type("Processes", "3");
  await save("Spam filter");
  await message();
  is("the spam filter", whm("panelkeel_spam_service").maxchildren, 3);
  await settle();
  await press("button", "Back to the start");
  await press("button", "Back to the start");
  says("first settings", await message(), "first settings");
  await done();
  is("all of them", [option("message_size_mb"), option("blocked_hosts"), option("relay_host")], ["50", "", ""]);
  quiet("mail server");

  section("Blocked mail and routing");
  await open(`${server}/mail-blocking`);
  await inspect("server blocked mail");
  await press("button", "Block a country");
  await choose("Country", "AQ");
  await press("button", "Block");
  await done();
  says("a country", await message(), "Antarctica is refused");
  await press("button", "Block domains");
  await type("Domains", "spam.example\n*.spam.example");
  await press("button", "Block");
  await done();
  await message();
  is("domains", whm("list_blocked_incoming_email_domains").domains.map((d) => d.domain).sort(), ["*.spam.example", "spam.example"]);
  await inspect("server blocked mail with entries");
  await press("button", "Allow Antarctica");
  says("allowed", await message(), "accepted again");
  is("none is blocked", whm("list_blocked_incoming_email_countries").countries, []);
  await settle();
  await open(`${server}/mail-routing`);
  await inspect("server mail routing");
  await press("button", "Change msone.example");
  await choose("Where mail goes", "remote");
  await press("button", "Save");
  await done();
  is("elsewhere", uapi("Email/list_mxs", { domain: "msone.example" })[0].mxcheck, "remote");
  whm("panelkeel_set_mail_routing", { user: "msone", domain: "msone.example", mxcheck: "auto" });
  quiet("blocked mail and routing");

  section("Reports and statistics");
  await open(`${server}/mail-delivery`);
  const all = (await rows("Deliveries")).join("\n");
  says("all accounts", all, "Account mstwo");
  says("and the others", all, "Account msone");
  await inspect("server mail delivery");
  await type("Account (optional)", "mstwo");
  await go("button", "Search deliveries");
  ok("only one account", (await rows("Deliveries")).every((r) => !r.includes("Account msone")));
  await type("Address", "info@msone.example");
  await press("button", "Show the way");
  await page.waitForFunction(() => document.querySelector("main").innerText.includes("Mail for info@msone.example"));
  says("the way of an address", await text(), "Mailbox here");
  await open(`${server}/mail-statistics`);
  says("who sends", (await rows("Accounts that send")).join("\n"), "msone msone.example");
  await inspect("server mail statistics");
  await press("button", "Senders msone");
  await page.waitForFunction(() => document.querySelector("dialog .area")?.getAttribute("aria-busy") === "false");
  says("senders of an account", await dialog(), "info@msone.example");
  await press("button", "Close");
  await closed();
  quiet("reports and statistics");

  section("Records and permissions");
  execFileSync(`${BIN}/uapi`, ["--user=msone", "EmailAuth", "disable_dkim", "domain=msone.example"]);
  execFileSync(`${BIN}/uapi`, ["--user=msone", "EmailAuth", "remove_dmarc", "domain=msone.example"]);
  await open(`${server}/mail-records`);
  says("one is missing", await text(), "1 domain without it.");
  await inspect("server mail records");
  await press("button", "Add everywhere DKIM");
  await press("button", "Add everywhere");
  says("added", await message(), "were added");
  await done();
  is("it signs again", uapi("EmailAuth/validate_current_dkims", { domain: "msone.example" })[0].state, "VALID");
  execFileSync("setpriv", ["--reuid", "msone", "--regid", "msone", "--clear-groups", "chmod", "-R", "a+rX", "/home/msone/mail"]);
  await open(`${server}/mail-accounts`);
  await press("button", "Permissions msone");
  await press("button", "Permissions");
  says("repaired", await message(), "of msone were changed.");
  is("for the account alone", execFileSync("find", ["/home/msone/mail", "-perm", "/077"], { encoding: "utf8" }), "");
  quiet("records and permissions");

}

if (PART !== "administrator") await asCustomer();
if (PART !== "customer") await asAdministrator();
await browser.close();
if (failed) {
  console.log(`${failed} checks failed`);
  process.exit(1);
}
