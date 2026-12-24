// Run by webmail.sh. Two people write to each other in a browser, and one of them sends an attack.
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const { BIN, DIR, PUPPETEER, SHOTS } = process.env;
const puppeteer = createRequire(`${PUPPETEER}/x.js`)("puppeteer-core");
const MAIL = "https://localhost:2096";
let failed = 0;
const ok = (name, good, got = "") => {
  if (!good) failed++;
  console.log(good ? `ok   ${name}` : `FAIL ${name}: ${typeof got === "string" ? got.slice(0, 500) : JSON.stringify(got)}`);
};
const is = (name, got, wanted) => ok(name, JSON.stringify(got) === JSON.stringify(wanted), `got ${JSON.stringify(got)}, wanted ${JSON.stringify(wanted)}`);
const uapi = (user, name, params) =>
  JSON.parse(execFileSync(`${BIN}/uapi`, [`--user=${user}`, "--output=json", ...name.split("/"), ...Object.entries(params).map(([k, v]) => `${k}=${encodeURIComponent(v)}`)], { encoding: "utf8" })).result;

const browser = await puppeteer.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  userDataDir: `${DIR}/chrome`,
  acceptInsecureCerts: true,
  args: ["--no-sandbox", "--no-proxy-server", "--lang=en-US", "--host-resolver-rules=MAP localhost:2096 127.0.0.1:20963, MAP localhost:2083 127.0.0.1:20833"],
});
const trouble = [], outside = [];
const watch = (page) => {
  page.on("console", (m) => m.type() === "error" && trouble.push(m.text()));
  page.on("pageerror", (e) => trouble.push(e.message));
  page.on("response", (r) => r.status() >= 400 && trouble.push(`${r.status()} ${r.url()}`));
  page.on("response", async (r) => {
    if (!r.request().headers()["x-roundcube-request"] || /json/.test(r.headers()["content-type"])) return;
    trouble.push(`not JSON: ${r.status()} ${r.url()} ${JSON.stringify(r.headers())} ${await r.text().catch((e) => e.message)}`);
  });
  page.on("requestfailed", (r) => {
    // The browser drops what still loads when the page changes.
    const why = r.failure()?.errorText;
    if (why !== "net::ERR_ABORTED") trouble.push(`failed: ${r.url()} ${why}`);
  });
  page.on("request", (r) => !/^(https:\/\/localhost:20(96|83)\/|data:|blob:|about:)/.test(r.url()) && outside.push(r.url()));
};
async function signIn(user, password, zone = "UTC") {
  const context = await browser.createBrowserContext();
  const page = await context.newPage();
  await page.setViewport({ width: 1280, height: 850 });
  watch(page);
  await page.emulateTimezone(zone);
  await page.goto(`${MAIL}/login/`);
  await page.type("#user", user);
  await page.type("#pass", password);
  await Promise.all([page.waitForNavigation({ waitUntil: "networkidle0" }), page.keyboard.press("Enter")]);
  await Promise.all([page.waitForNavigation({ waitUntil: "networkidle0" }), page.waitForSelector("aria/Open the inbox").then((a) => a.click())]);
  await page.waitForSelector("#messagelist", { timeout: 15000 }).catch(() => ok(`${user} gets in`, false, page.url()));
  return page;
}
const shot = async (page, name) => {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path: `${SHOTS}/${name}.png` });
};
const base = (page) => page.url().replace(/(\/cpsess\d+\/).*/, "$1");
const row = (subject) => `xpath///table[@id="messagelist"]//tr[contains(., "${subject}")]`;
/** Looks for new mail until it is there. */
async function arrives(page, subject) {
  for (let n = 0; n < 20; n++) {
    await page.evaluate(() => window.rcmail.command("checkmail"));
    if (await page.waitForSelector(row(subject), { timeout: 1500 }).catch(() => null)) return true;
  }
  return false;
}

// ---- one writes ----
const one = await signIn("info@wmone.example", "one-Secret-1");
ok("the mailbox opens", await one.$("#messagelist"), await one.content());
await shot(one, "webmail");
is("with the usual folders", await one.$$eval("#mailboxlist > li > a", (all) => all.map((a) => a.textContent.trim())), ["Inbox", "Drafts", "Sent", "Trash"]);
const back = await one.$eval("#taskmenu a.panel, #taskmenu a[href$='/home']", (a) => [a.textContent.trim(), a.pathname.replace(/\d+/, "")]).catch((e) => e.message);
is("the program has a way to the panel", back, ["Panel", "/cpsess/home"]);
await one.goto(`${base(one)}?_task=mail&_action=compose&_to=info@wmtwo.example`, { waitUntil: "networkidle0" });
is("the sender is the mailbox", await one.$eval("#_from option", (o) => o.textContent), "info@wmone.example");
await one.type("#compose-subject", "Größe 日本");
await one.type("#composebody", "Hello from the browser.");
writeFileSync(`${DIR}/attached.txt`, "attached ".repeat(150_000));
const input = await one.$('input[type="file"][name="_attachments[]"]');
await input.uploadFile(`${DIR}/attached.txt`);
await one.waitForSelector("#attachment-list li:not(.uploading) .attachment-name", { timeout: 20000 });
await shot(one, "webmail-compose");
await one.evaluate(() => window.rcmail.command("send", ""));
await one.waitForFunction(() => window.rcmail?.env.action !== "compose" || document.querySelector("#messagestack .error"), { timeout: 30000 })
  // Seen once in many runs, although the message had left. This says what the page was doing.
  .catch(async () => ok("the page goes on after sending", false, `${one.url()} ${await one.evaluate(() => `${document.readyState} busy=${window.rcmail?.busy} ${window.rcmail?.env.action} ${document.querySelector("#messagestack")?.textContent}`)}`));
ok("a message with an attachment is sent", !(await one.$("#messagestack .error")), await one.$eval("#messagestack", (e) => e.textContent).catch(() => ""));

// ---- the other reads and answers ----
const two = await signIn("info@wmtwo.example", "two-Secret-1", "Asia/Tokyo");
ok("the other mailbox opens too", await two.$("#messagelist"), two.url() + (await two.content()));
ok("and arrives", await arrives(two, "Größe 日本"), await two.$eval("#messagelist", (e) => e.outerHTML));
await shot(two, "webmail-two");
const uid = await two.evaluate(() => Object.keys(window.rcmail.env.messages)[0]);
await two.goto(`${base(two)}?_task=mail&_mbox=INBOX&_uid=${uid}&_action=show`, { waitUntil: "networkidle0" });
is("with its text", (await two.$eval("#messagebody", (e) => e.textContent)).trim(), "Hello from the browser.");
is("and its attachment", await two.$eval("#attachment-list .attachment-name", (e) => e.textContent), "attached.txt");
const shown = (await two.evaluate(() => document.body.innerText)).match(/on (\d{4}-\d\d-\d\d \d\d:\d\d)/)?.[1];
const late = (Date.now() + 9 * 3600_000 - Date.parse(`${shown}:00Z`)) / 1000;
ok("the time is that of the reader's place", late >= 0 && late < 180, `${shown}, ${late} s`);
const size = await two.evaluate(async () => {
  const link = document.querySelector("#attachment-list a.filename, #attachment-list a");
  return (await (await fetch(`${link.href}&_download=1`)).text()).length;
});
is("which is whole", size, 1_350_000);
await shot(two, "webmail-message");
const folders = await one.evaluate(async () => { window.rcmail.command("list", "INBOX.Sent"); await new Promise((r) => setTimeout(r, 1500)); return document.querySelector("#messagelist").textContent; });
ok("the sender keeps a copy", folders.includes("Größe 日本"), folders);
is("nothing in the browser failed so far", trouble.splice(0), []);
is("and nobody else was asked for anything", outside.splice(0), []);

// ---- an attack by mail ----
const bad = `<img src="https://spy.example/a.png"><script>top.pwned=1</script><img src=x onerror="top.pwned=1"><svg onload="top.pwned=1"></svg>
<style>@import "https://spy.example/b.css"; body{background:url(https://spy.example/c.png)}</style><form action="https://spy.example/"><input name=x><button>go</button></form>
<a href="javascript:top.pwned=1">link</a><iframe src="https://spy.example/"></iframe><b>visible</b>`;
execFileSync("python3", ["-I", "-c",
  "import smtplib,ssl,sys\nfrom email.message import EmailMessage\nm=EmailMessage();m['From']='info@wmtwo.example';m['To']='info@wmone.example';m['Subject']='<img src=x onerror=top.pwned=1> attack';m.set_content('x');m.add_alternative(sys.argv[1],subtype='html')\ns=smtplib.SMTP('127.0.0.1',2587,timeout=30);s.starttls(context=ssl._create_unverified_context());s.login('info@wmtwo.example','two-Secret-1');s.send_message(m)",
  bad]);
await one.goto(`${base(one)}?_task=mail&_mbox=INBOX`, { waitUntil: "networkidle0" });
ok("a message with an attack arrives", await arrives(one, "attack"));
const evil = await one.evaluate(() => Object.keys(window.rcmail.env.messages)[0]);
await one.goto(`${base(one)}?_task=mail&_mbox=INBOX&_uid=${evil}&_action=show`, { waitUntil: "networkidle0" });
ok("it is shown", (await one.$eval("#messagebody", (e) => e.textContent)).includes("visible"));
ok("and does nothing", await one.evaluate(() => window.pwned === undefined));
is("its pictures are not loaded", outside.splice(0), []);
is("nothing is left that could send", await one.$$eval("#messagebody iframe, #messagebody script, #messagebody form[action*=spy]", (all) => all.length), 0);
await shot(one, "webmail-attack");
// Even a script that got into the page could not talk to its owner.
ok("the policy stops a script that got in", await one.evaluate(() => fetch("https://spy.example/").then(() => false, () => true)));
trouble.length = outside.length = 0;

// ---- from the panel ----
const owner = await (await browser.createBrowserContext()).newPage();
watch(owner);
await owner.emulateTimezone("Asia/Tokyo");
await owner.goto("https://localhost:2083/login/");
await owner.type("#user", "wmone");
await owner.type("#pass", "wmone-Secret-1");
await Promise.all([owner.waitForNavigation(), owner.keyboard.press("Enter")]);
await owner.goto(`${owner.url()}mailboxes`, { waitUntil: "networkidle0" });
for (const login of ["info@wmone.example", "wmone"]) {
  const opened = new Promise((done) => browser.once("targetcreated", done));
  await (await owner.waitForSelector(`aria/Open webmail ${login}[role="button"]`)).click();
  const tab = await (await opened).page();
  await (await tab.waitForSelector("aria/Open the inbox", { timeout: 15000 })).click();
  const there = await tab.waitForFunction((n) => document.querySelector(".header-title.username")?.textContent.includes(n), { timeout: 15000 }, login).then(() => true, () => false);
  ok(`the owner opens the webmail of ${login} without its password`, there, tab.url());
  await tab.close();
}

// ---- contacts belong to one mailbox ----
const other = await signIn("other@wmone.example", "one-Secret-2");
const names = async (page) => (await (await page.goto(`${base(page)}?_task=addressbook`, { waitUntil: "networkidle0" })).text(), page.evaluate(async () => {
  [...document.querySelectorAll("#directorylist a")].find((a) => a.textContent.includes("Collected Recipients")).click();
  await new Promise((r) => setTimeout(r, 1500));
  return [...document.querySelectorAll("#contacts-table td.name")].map((e) => e.textContent.trim());
}));
is("whom the first one wrote to is in its contacts", await names(one), ["Info"]);
is("and in nobody else's", await names(other), []);

// ---- the end ----
is("the owner of the account signs everybody out", uapi("wmtwo", "Email/terminate_mailbox_sessions", {}).status, 1);
await two.goto(base(two), { waitUntil: "networkidle0" });
is("the browser is back at the panel's form", two.url(), `${MAIL}/login/`);
is("nothing in the browser failed", trouble, []);
await browser.close();
process.exit(failed ? 1 : 0);
