// Run by webmail-pages.sh. Uses the pages as the owner of a mailbox, and checks with the commands of the account what really happened.
import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const { BIN, DIR, PUPPETEER, SHOTS } = process.env;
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
const uapi = (name, params = {}) => run("uapi", ["--user=wpone", "--output=json", ...name.split("/"), ...pairs(params)]).result.data;

// ---- the browser ----
const browser = await puppeteer.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  userDataDir: `${DIR}/chrome`,
  acceptInsecureCerts: true,
  args: ["--no-sandbox", "--no-proxy-server", "--lang=en-US",
    "--host-resolver-rules=MAP localhost:2083 127.0.0.1:20833, MAP localhost:2096 127.0.0.1:20963"],
});
const page = await browser.newPage();
const trouble = [];
page.on("console", (m) => ["error", "warn"].includes(m.type()) && trouble.push(`${page.url()}: ${m.text()}`));
page.on("pageerror", (e) => trouble.push(`${page.url()}: ${e.message}`));
page.on("request", (r) => !/^(https:\/\/localhost:20(83|96)\/|data:|about:)/.test(r.url()) && trouble.push(`asks for ${r.url()}`));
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
  const keys = await page.evaluate(() => document.body.innerText.match(/\b(?!server\.example\.com)(kit|frame|email|deliveries|twofactor|webmail|customer|groups)\.[a-z-]+(\.[a-z]+)*\b/gi));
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
/** What fails in one part does not keep the others from running. */
const part = async (name, run) => {
  console.log(`== ${name}`);
  await run().catch(async (e) => {
    ok(`${name} stopped`, false, e.stack.split("\n").filter((l) => !l.includes("node_modules")).join(" "));
    if (SHOTS) await page.screenshot({ path: `${SHOTS}/failed-${name.replaceAll(" ", "-")}.png` });
    trouble.length = 0;
  });
};
const BAD = "<img src=x onerror=window.pwned=1>";
const M = "https://localhost:2096";
const INFO = "info@wpone.example";
let home;
const signIn = async (user, password, code) => {
  await page.goto(`${M}/login/`, { waitUntil: "load" });
  await page.type("#user", user);
  await page.type("#pass", password);
  await Promise.all([page.waitForNavigation({ waitUntil: "load" }), page.keyboard.press("Enter")]);
  if (code) {
    await page.type("#code", code);
    await Promise.all([page.waitForNavigation({ waitUntil: "load" }), page.keyboard.press("Enter")]);
  }
  await settle();
  home = page.url().match(/^https:\/\/[^/]+\/cpsess\d+/)?.[0];
};
const totp = (secret, steps = 0) => {
  const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret].map((c) => letters.indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const count = Buffer.alloc(8);
  count.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + steps));
  const sum = createHmac("sha1", key).update(count).digest();
  return String((sum.readUInt32BE(sum[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
};
const mail = (from, subject) => execFileSync("python3", ["-c", "import smtplib,sys\ns=smtplib.SMTP('127.0.0.1',2525,timeout=30);s.sendmail(sys.argv[1],[sys.argv[2]],sys.argv[3])", from, INFO,
  `From: ${from}\r\nTo: ${INFO}\r\nSubject: ${subject}\r\n\r\nHello ${BAD}\r\n`]);
const eventually = async (read, good) => {
  for (let n = 0; n < 60; n++) {
    if (good(read())) break;
    await new Promise((later) => setTimeout(later, 250));
  }
  return read();
};
const menu = () => page.$$eval("#menu a", (all) => all.map((a) => a.textContent.trim()));

await part("Overview", async () => {
  await signIn(INFO, "box-Secret-1");
  ok("signing in leads to the overview", page.url().endsWith("/home"), page.url());
  is("the menu has the pages of a mailbox", await menu(), ["Home", "Inbox", "Automatic answer", "Mail filters", "Forwarding", "Spam filter", "Unknown senders", "Track delivery", "Mailing lists", "Calendars and contacts", "Calendar sharing", "Password", "Two-factor sign-in", "Contact addresses", "Set up a mail program", "Space in use", "Preferences"]);
  says("whose it is", await page.$eval("body", (e) => e.innerText), INFO);
  says("without a contact address there is advice", await text(), "Name another address of yours");
  await inspect("webmail home");
  quiet("overview");
});

await part("Automatic answer", async () => {
  await open(`${home}/responders`);
  await press("button", "Create an answer");
  is("there is no choice of an address", await page.$$eval("dialog [name=email], dialog [name=domain]", (all) => all.length), 0);
  await type("Name of the sender", "Info");
  await type("Subject", `Away ${BAD}`);
  await type("Text", "I am away until Monday.");
  await inspect("webmail responder dialog");
  await press("button", "Create an answer");
  await done();
  is("saved", uapi("Email/get_auto_responder", { email: INFO }).body.trim(), "I am away until Monday.");
  await inspect("webmail responders");
  quiet("automatic answer");
});

await part("Filters", async () => {
  await open(`${home}/filters`);
  await inspect("webmail filters empty");
  await go("link", "Create a filter");
  await type("Name of the filter", BAD);
  await page.select("[name=part1]", "$header_subject:");
  await type("Value (optional)", "offer");
  await inspect("webmail filter editor");
  is("the folder has a simple name", await page.$eval("[name=dest1]", (e) => e.value), "Archive");
  const folder = await page.$("[name=dest1]");
  await folder.evaluate((e) => (e.value = ""));
  await folder.type("Shop / Offers");
  await go("button", "Create a filter");
  is("stored for this mailbox", uapi("Email/list_filters", { account: INFO }).map((f) => [f.filtername, f.actions.map((a) => a.dest)]), [[BAD, ["/home/wpone/mail/wpone.example/info/.Shop.Offers/"]]]);
  says("and shown with the name that the inbox has", await text(), "Shop / Offers");
  is("and not for the account", uapi("Email/list_filters", { account: "wpone" }), []);
  await inspect("webmail filters");
  quiet("filters");
});

await part("Forwarding", async () => {
  await open(`${home}/forwarders`);
  await press("button", "Create a forwarder");
  await type("Goes to", "phone@out.example, wrong@out.example");
  await inspect("webmail forwarder dialog");
  await press("button", "Create a forwarder");
  await done();
  await press("button", "Delete wrong@out.example");
  await press("button", "Delete");
  await done();
  is("one is left", uapi("Email/list_forwarders", { domain: "wpone.example" }).filter((f) => f.dest === INFO).map((f) => f.forward), ["phone@out.example"]);
  await inspect("webmail forwarders");
  quiet("forwarding");
});

await part("Spam filter", async () => {
  await open(`${home}/spam`);
  await type("Delete from a score of", "7");
  await press("button", "Start deleting");
  await message();
  await settle();
  is("saved for this mailbox", [uapi("Email/get_spam_settings", { account: INFO }).spam_auto_delete_score, uapi("Email/get_spam_settings", { account: "other@wpone.example" }).spam_auto_delete ?? 0], [7, 0]);
  await inspect("webmail spam");
  await press("button", "Stop deleting");
  await message();
  await settle();
  is("and off", uapi("Email/get_spam_settings", { account: INFO }).spam_auto_delete ?? 0, 0);
  quiet("spam filter");
});

await part("Unknown senders", async () => {
  const queue = () => uapi("BoxTrapper/list_queued_messages", { email: INFO }).map((m) => m.from);
  await open(`${home}/unknown-senders`);
  await press("button", "Let it wait");
  says("turned on", await message(), "now waits");
  mail("eve@out.example", `Question ${BAD}`);
  is("a message waits", await eventually(queue, (q) => q.length === 1), ["eve@out.example"]);
  await open(`${home}/unknown-senders`);
  await inspect("webmail unknown senders");
  await press("button", `Deliver Question ${BAD}`);
  says("it is delivered", await message(), "on its way");
  await settle();
  await press("button", "Let it arrive");
  await message();
  await settle();
  is("off again", uapi("BoxTrapper/get_status", { email: INFO }), 0);
  quiet("unknown senders");
});

await part("Track delivery", async () => {
  await open(`${home}/mail-delivery`);
  says("the own mail is there", (await rows("Deliveries")).join("\n"), INFO);
  ok("no mail of the neighbour", !(await text()).includes("other@wpone.example"), await text());
  await press("button", "Show the way");
  await page.waitForFunction((a) => document.querySelector("main").innerText.includes(`Mail for ${a}`), {}, INFO);
  await inspect("webmail mail delivery");
  quiet("track delivery");
});

await part("Mailing lists", async () => {
  await open(`${home}/mailing-lists`);
  ok("only the list that was handed over", (await text()).includes("news@wpone.example") && !(await text()).includes("team@wpone.example"), await text());
  await inspect("webmail mailing lists");
  await go("link", "news@wpone.example");
  await press("button", "Add members");
  await type("Addresses", "zoe@out.example");
  await choose("What they get", "silent");
  await press("button", "Add members");
  await done();
  ok("a new member", uapi("PanelKeelLists/list_members", { list: "news@wpone.example" }).members.some((m) => m.address === "zoe@out.example"));
  ok("nothing offers what only the account can do", !/Managed in webmail by|Delete the list/.test(await text()), await text());
  await inspect("webmail mailing list");
  quiet("mailing lists");
});

await part("Calendars", async () => {
  await open(`${home}/calendars`);
  await press("button", "Add");
  await type("Name", "Family");
  await press("button", "Add");
  await message();
  await done();
  const own = () => Object.assign({}, ...uapi("CPDAVD/list_users"))[INFO] ?? {};
  const [id] = Object.entries(own()).find(([, c]) => c.displayname === "Family") ?? [];
  ok("a calendar of the mailbox", id, own());
  await inspect("webmail calendars");
  await open(`${home}/calendar-sharing`);
  await press("button", "Share");
  await inspect("webmail sharing dialog");
  await choose("What", id);
  await choose("With", "other@wpone.example");
  await press("button", "Share");
  await message();
  await done();
  is("shared with the neighbour", uapi("CPDAVD/list_delegates").map((s) => [s.delegator, s.delegatee, s.calname]), [[INFO, "other@wpone.example", "Family"]]);
  await inspect("webmail sharing");
  quiet("calendars");
});

await part("Mail programs", async () => {
  await open(`${home}/devices`);
  says("what a program asks for", await text(), "993 with SSL/TLS");
  await inspect("webmail devices");
  await type("Send these settings to", "tablet@out.example");
  await press("button", "Send");
  says("the settings are sent", await message(), "on their way");
  quiet("mail programs");
});

await part("Space in use", async () => {
  await open(`${home}/disk-usage`);
  says("the inbox is there", (await rows("Folders")).join("\n"), "INBOX");
  await inspect("webmail disk usage");
  await press("button", "Clean up INBOX");
  await choose("Which messages", "all");
  await inspect("webmail clean up");
  await press("button", "Clean up");
  says("cleaned", await message(), "were deleted");
  await done();
  ok("the inbox is empty", (await rows("Folders")).some((r) => /^INBOX 0 /.test(r)), await rows("Folders"));
  quiet("space in use");
});

await part("Contact addresses", async () => {
  await open(`${home}/contacts`);
  await type("Your other address (optional)", "me@out.example");
  await type("Password of this mailbox", "wrong-Secret-1");
  await press("button", "Save");
  ok("a wrong password changes nothing", (await alertText()).length > 10);
  await type("Password of this mailbox", "box-Secret-1");
  await press("button", "Save");
  says("the right one does", await message(), "were saved");
  await settle();
  is("the address is shown", await page.$eval("[name=first]", (e) => e.value), "me@out.example");
  await inspect("webmail contacts");
  trouble.length = 0;
});

await part("Preferences", async () => {
  await open(`${home}/preferences`);
  await check("Sort mail by address");
  await inspect("webmail preferences");
  await press("button", "Save");
  await message();
  await settle();
  is("sorting by address", uapi("Email/get_mailbox_autocreate", { email: INFO }), 1);
  quiet("preferences");
});

await part("Two-factor sign-in", async () => {
  await open(`${home}/two-factor`);
  await press("button", "Turn on");
  const key = await (await page.waitForSelector("dialog .secret code")).evaluate((e) => e.textContent);
  await inspect("webmail two-factor dialog");
  await type("2. The code that the app shows", totp(key, -1));
  await type("Password", "box-Secret-1");
  await press("button", "Turn on");
  await message();
  await done();
  await inspect("webmail two-factor");
  await page.deleteCookie(...(await page.cookies()));
  await signIn(INFO, "box-Secret-1", totp(key));
  ok("the code opens the mailbox", home, page.url());
  await open(`${home}/two-factor`);
  await press("button", "Turn off");
  await type("Code with 6 digits", totp(key, 1));
  await press("button", "Turn off");
  await message();
  await done();
  trouble.length = 0;
});

await part("Password", async () => {
  await open(`${home}/password`);
  await inspect("webmail password");
  await type("Current password", "wrong-Secret-1");
  await type("New password", "new-Secret-2");
  await press("button", "Change the password");
  ok("a wrong password changes nothing", (await alertText()).length > 10);
  await type("Current password", "box-Secret-1");
  await type("New password", "new-Secret-2");
  await press("button", "Change the password");
  await page.waitForFunction(() => document.querySelector("main a[href='/login/']"));
  await inspect("webmail password changed");
  await open(`${home}/home`);
  ok("the old session is over", page.url().includes("/login/"), page.url());
  trouble.length = 0;
  await signIn(INFO, "new-Secret-2");
  ok("the new password opens the mailbox", home, page.url());
});

await part("The account's main mailbox", async () => {
  await signIn("wpone", "main-Secret-1");
  is("has only what belongs to it", await menu(), ["Home", "Inbox", "Unknown senders", "Calendars and contacts", "Set up a mail program", "Space in use", "Preferences"]);
  for (const path of (await page.$$eval("#menu a", (all) => all.map((a) => a.getAttribute("href")))).filter((p) => !p.endsWith("/"))) {
    await open(`${M}${path}`);
    await inspect(`main mailbox ${path.split("/").pop()}`);
  }
  await page.goto(`${home}/password`);
  ok("no page for its password", (await page.title()).length > 0 && !(await page.$("[name=new]")));
  trouble.length = 0;
});

await part("The hosting customer", async () => {
  // A mailbox with a code, whose owner lost the phone.
  await signIn(INFO, "new-Secret-2");
  await open(`${home}/two-factor`);
  await press("button", "Turn on");
  const key = await (await page.waitForSelector("dialog .secret code")).evaluate((e) => e.textContent);
  await type("2. The code that the app shows", totp(key));
  await type("Password", "new-Secret-2");
  await press("button", "Turn on");
  await message();
  await done();
  const mine = "https://localhost:2083";
  await page.goto(`${mine}/login/`, { waitUntil: "load" });
  await page.type("#user", "wpone");
  await page.type("#pass", "main-Secret-1");
  await Promise.all([page.waitForNavigation({ waitUntil: "load" }), page.keyboard.press("Enter")]);
  await settle();
  const customer = page.url().match(/^https:\/\/[^/]+\/cpsess\d+/)[0];
  await open(`${customer}/mailboxes`);
  await press("button", `Turn off its codes ${INFO}`);
  await press("button", "Turn off its codes");
  says("turns the codes off", await message(), "without a code now");
  await done();
  is("which no longer has any", uapi("PanelKeelWebmail/list_two_factor"), []);
  await open(`${customer}/mailing-list?list=team@wpone.example`);
  await press("button", "Add a mailbox");
  await choose("Mailbox", "other@wpone.example");
  await press("button", "Add a mailbox");
  await message();
  await done();
  is("hands a list over", uapi("Email/get_mailman_delegates", { list: "team@wpone.example" }).delegates, ["other@wpone.example"]);
  await inspect("customer list with managers");
  await press("button", "Remove other@wpone.example");
  await press("button", "Remove");
  await message();
  await done();
  is("and takes it back", uapi("Email/get_mailman_delegates", { list: "team@wpone.example" }).delegates, []);
  quiet("hosting customer");
});

await browser.close();
process.exit(failed ? 1 : 0);
