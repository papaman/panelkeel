// Run by customer-screens.sh. PART=terminal and the like runs only one part.
import { execFileSync } from "node:child_process";
import { spawn, spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { alertText, choose, dialog, done, finish, go, inspect, is, message, ok, open, page, press, quiet, rows, says, section, settle, signIn, text, type, uapi } from "./browser.mjs";

const { PART, PASSWORD, USER } = process.env;
const wants = (part) => !PART || PART === part;
const has = (name, all, wanted) => says(name, all, wanted);
const home = await signIn(USER, PASSWORD);

if (wants("home")) {
  section("First steps and what is counted");
  await open(home);
  await page.waitForSelector("main .steps");
  await inspect("first steps");
  is("five beginnings", await page.$$eval("main .steps a", (all) => all.length), 5);
  await press("button", "Close these steps");
  await page.waitForFunction(() => !document.querySelector("main .steps"));
  await open(home);
  await page.waitForSelector("main .measures");
  is("closed for good", await page.$$eval("main .steps", (all) => all.length), 0);
  await open(`${home}/statistics`);
  await press("button", "Stop counting csone.example");
  has("the website is no longer counted", await message(), "no longer counted");
  is("really", uapi("PanelKeel/list_visit_counting")[0].counted, 0);
  await inspect("statistics with a choice");
  await press("button", "Count visitors csone.example");
  has("and again", await message(), "from now on");
  quiet("first steps");
}

if (wants("terminal")) {
  section("Terminal");
  const shown = () => page.$eval(".terminal .paper", (e) => e.innerText.replaceAll("\u00a0", " "));
  const comes = (text) => page.waitForFunction((t) => document.querySelector(".terminal .paper")?.innerText.replaceAll("\u00a0", " ").includes(t), { timeout: 10000 }, text)
    .then(() => ok(`“${text}” comes`, true), async () => ok(`“${text}” comes`, false, await shown()));
  await open(`${home}/terminal`);
  await inspect("terminal warning");
  await press("button", "I understand, open the terminal");
  await page.waitForSelector(".terminal");
  is("the cursor is in the terminal", await page.evaluate(() => document.activeElement.closest(".terminal") !== null), true);
  await comes("$");
  await page.keyboard.type("echo $((6*7))<b>x</b>");
  await page.keyboard.press("Enter");
  await page.keyboard.type("printf '\\033[1;31mred\\033[0m \\033[44mblue\\033[0m h\\303\\251 \\346\\227\\245\\346\\234\\254 <img src=x onerror=window.pwned=1>\\n'");
  await page.keyboard.press("Enter");
  await comes("red blue hé 日本 <img src=x onerror=window.pwned=1>");
  await page.keyboard.type("printf 'one\\ntwo\\nthree\\n' > list; vim -u NONE -N list");
  await page.keyboard.press("Enter");
  await comes('"list" 3L');
  await page.keyboard.type("jddifour ");
  await page.keyboard.press("Escape");
  await comes("four three");
  await page.keyboard.type(":wq");
  await page.keyboard.press("Enter");
  // An editor that ends throws away what was typed too early.
  await page.waitForFunction(() => /\$\s*$/.test(document.querySelector(".terminal .paper").innerText), { timeout: 10000 });
  await page.keyboard.type("clear; cat list | tr '\\n' '-'; stty size");
  await page.keyboard.press("Enter");
  await comes("one-four three-");
  await page.keyboard.type("seq 1 300");
  await page.keyboard.press("Enter");
  await comes("\n300");
  await page.keyboard.type("echo UPP");
  await page.keyboard.press("Backspace");
  await page.keyboard.press("Enter");
  await page.keyboard.press("ArrowUp");
  await page.keyboard.press("Enter");
  await comes("UP\n");
  await inspect("terminal");
  await page.focus(".terminal textarea");
  await page.keyboard.type("exit");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => /ended/i.test(document.querySelector("main [role=status]")?.innerText ?? ""), { timeout: 10000 });
  ok("the end is said", true);
  await inspect("terminal ended");
  await open(`${home}/terminal`);
  await page.waitForSelector(".terminal");
  ok("the warning comes only once", true);
  quiet("terminal");
}

if (wants("ftp")) {
  section("Public FTP folder");
  const place = "ftp://127.0.0.1:20021/";
  const fetch = (path, ...more) => spawnSync("curl", ["-sS", "--noproxy", "*", "-m", "15", "-u", `anonymous@${USER}.example:x`, place + path, ...more], { encoding: "utf8" });
  await open(`${home}/public-ftp`);
  await inspect("public ftp closed");
  await press("button", "Open the folder");
  await inspect("public ftp question");
  await press("button", "Open the folder");
  await done();
  says("it says so", await message(), "Everybody can read");
  await type("Text (optional)", "Hello <b>visitor</b>");
  await press("button", "Save");
  says("the text is saved", await message(), "Saved");
  writeFileSync(`/home/${USER}/public_ftp/hello.txt`, "PUBLIC\n");
  is("everybody can read", fetch("hello.txt").stdout, "PUBLIC\n");
  says("and sees the text", fetch("", "-v").stderr, "Hello <b>visitor</b>");
  await open(`${home}/public-ftp`);
  is("the text is there again", await page.$eval("textarea", (e) => e.value), "Hello <b>visitor</b>");
  await inspect("public ftp open");

  section("FTP connections");
  await open(`${home}/ftp-connections`);
  says("nobody yet", await text(), "Nobody is connected");
  await inspect("ftp connections empty");
  writeFileSync(`/home/${USER}/public_ftp/<img src=x onerror=window.pwned=1>.bin`, Buffer.alloc(20_000_000));
  const slow = spawn("curl", ["-sS", "--noproxy", "*", "-u", `anonymous@${USER}.example:x`, "--limit-rate", "100000", "-o", "/dev/null", `${place}%3Cimg%20src=x%20onerror=window.pwned=1%3E.bin`]);
  const ended = new Promise((next) => slow.on("exit", next));
  for (let i = 0; i < 20 && !(await rows("Connected now")).length; i++) {
    await new Promise((next) => setTimeout(next, 200));
    await press("button", "Look again");
    // A hidden table gives the text of its hidden labels too.
    await settle();
  }
  says("a connection is shown", (await rows("Connected now")).join(), `anonymous@${USER}.example 127.0.0.1`);
  says("with what it does", (await rows("Connected now")).join(), "Downloading");
  await inspect("ftp connections");
  await press("button", `Disconnect anonymous@${USER}.example`);
  says("it asks first", await dialog(), "stop in the middle");
  await press("button", "Disconnect");
  await done();
  ok("the transfer ended", (await ended) !== 0);
  await message();
  await open(`${home}/public-ftp`);
  await press("button", "Close the folder");
  await message();
  ok("closed for everybody", fetch("hello.txt").status !== 0);
  await open(`${home}/ftp`);
  await inspect("ftp accounts");
  quiet("ftp");
}

if (wants("leech")) {
  section("Shared passwords");
  const dir = "public_html/members";
  uapi("Fileman/mkdir", { path: "/public_html", name: "members" });
  await open(`${home}/leech-protection`);
  await go("link", "members");
  says("an open folder", await text(), "asks nobody for a password");
  await inspect("leech open folder");
  uapi("DirectoryPrivacy/configure_directory_protection", { dir, enabled: 1, authname: "Members" });
  uapi("DirectoryPrivacy/add_user", { dir, user: "ann", password: "first-Secret-5" });
  await open(`${home}/leech-protection?dir=${dir}`);
  await press("button", "Watch it");
  await type("Places in two hours", "1");
  await choose("What happens then", "tell");
  await press("button", "Save");
  says("what is missing is said in the form", await alertText(), "Choose an email address");
  await inspect("leech form");
  await choose("What happens then", "close");
  await press("button", "Save");
  await done();
  says("it says so", await message(), "is watched");
  await inspect("leech watched");
  writeFileSync(`/home/${USER}/${dir}/a`, "x");
  for (const place of ["127.0.0.10", "127.0.0.11"]) {
    execFileSync("curl", ["-s", "--noproxy", "*", "--interface", place, "-u", "ann:first-Secret-5", "-H", `Host: ${USER}.example`, "-o", "/dev/null", "http://127.0.0.1/members/a"]);
  }
  for (let i = 0; i < 25 && !(await rows("Closed passwords")).length; i++) {
    await new Promise((next) => setTimeout(next, 300));
    await open(`${home}/leech-protection?dir=${dir}`);
  }
  says("the closed password is shown", (await rows("Closed passwords")).join(), "ann");
  await inspect("leech closed");
  await press("button", "New password ann");
  await press("button", "Generate");
  await press("button", "Save");
  await done();
  says("a new one opens it", await message(), "Saved the password of ann");
  is("nobody is closed", await rows("Closed passwords"), []);
  await press("button", "Stop watching");
  await press("button", "Stop watching");
  await done();
  says("it stops", await message(), "no longer watched");
  await open(`${home}/leech-protection`);
  says("the list of folders", (await rows("Folders in here")).join(), "members Protected Not watched");
  quiet("leech");
}

if (wants("libraries")) {
  section("Repositories and libraries");
  const comes = (wanted) => page.waitForFunction((t) => document.querySelector("main").innerText.includes(t), { timeout: 60000 }, wanted)
    .then(() => ok(`“${wanted}” comes`, true), async () => ok(`“${wanted}” comes`, false, await text()));
  await open(`${home}/repositories`);
  await go("button", "History and files Code");
  await comes("Second change");
  await inspect("repository history");
  await go("link", "Second change");
  await comes("+two");
  await inspect("one commit");
  await go("link", "Files at this point");
  await go("link", "deep/");
  await go("link", "page.html");
  await comes("<img src=x onerror=window.pwned=1>");
  await inspect("a file of a repository");
  await go("button", "Its commits");
  await comes("Only commits that changed “deep/page.html”.");
  await open(`${home}/repository-history?root=/home/${USER}/code&find=second`);
  is("the search finds one", (await rows("Commits")).length, 1);
  is("nothing ran", await page.evaluate(() => window.pwned), undefined);

  await open(`${home}/perl-modules`);
  await type("Find a module", "text::csv");
  await press("button", "Find");
  await comes("Text::CSV_XS");
  await inspect("Perl modules found");
  await press("button", "Install Text::CSV");
  await page.waitForFunction(() => [...document.querySelectorAll("main table")].some((t) => /Install again/.test(t.innerText) && /Text::CSV/.test(t.innerText)), { timeout: 60000 });
  ok("it is installed", true);
  await inspect("Perl modules");
  await press("button", "Remove Text::CSV");
  await inspect("remove a module");
  await press("button", "Remove");
  await done();
  await comes("Nothing installed yet.");
  await open(`${home}/php-packages`);
  await comes("Nothing installed yet.");
  await inspect("PEAR packages");
  quiet("libraries");
}

if (wants("shell")) {
  section("API shell");
  await open(`${home}/api-shell`);
  await type("Function", "Nothing/here");
  is("an unknown function is said", await page.$eval("form input", (e) => e.validationMessage), "This server has no such function.");
  await type("Function", "Fileman/list_files");
  await type("Value of dir", `/home/${USER}`);
  await press("button", "Add a value");
  await page.keyboard.type("show_hidden");
  await page.keyboard.press("Tab");
  await page.keyboard.type("1");
  says("the address", await text(), "/execute/Fileman/list_files?dir=%2Fhome%2Fcsone&show_hidden=1");
  await page.click("summary");
  await type("First result (optional)", "0");
  await type("How many results (optional)", "5");
  says("the data", await text(), '"api.paginate_size": "5"');
  await inspect("API shell");
  await press("button", "Run");
  await page.waitForSelector("main .note.good");
  says("the answer", await text(), "The function reports success.");
  await inspect("answer as a tree");
  await press("button", "Table");
  await inspect("answer as a table");
  await press("button", "Text");
  says("as text", await text(), '"status": 1');
  await type("Function", "Email/add_pop");
  await type("Value of email", "x");
  await type("Value of password", "short");
  await press("button", "Run");
  await page.waitForSelector("main .note.bad:not([hidden])");
  says("a failure", await text(), "The function reports a failure.");
  await choose("Which API", "1");
  await type("Function", "AddonDomain/listaddondomains");
  await type("Only these fields (optional)", "domain, dir");
  says("the older one", await text(), "&api2_columns=1&api2_columns_a=domain&api2_columns_b=dir");
  await press("button", "Run");
  await page.waitForSelector("main .note.good");
  is("no error from it", (await text()).includes("cpanelresult"), true);
  quiet("API shell");
}

if (wants("html")) {
  section("HTML editor");
  const at = `/home/${USER}/public_html/page.html`;
  // Written by an attacker, and by somebody who forgets end tags.
  const PAGE = `<!DOCTYPE html>
<html><head><title>T</title><style>.a{color:red}</style></head>
<BODY class="x" onload="window.pwned=1">
<!-- a note --><?php echo "<b>" . '>' ?>
<h1 id="top" class=big>Caf&eacute; &amp; Bar &unknown; caf\u00e9</h1>
<p onclick="window.pwned=2" style="color: rgb(200, 0, 0); position:fixed; background:url(https://evil.example/x)">One <b>two</b> three
<p>Unclosed &nbsp;<a href="javascript:window.pwned=3" target=_blank>link</a>
<ul><li>a<li>b</ul>
<img src=x onerror="window.pwned=4" alt="Cat"><svg onload="window.pwned=5"><script>window.pwned=6</script></svg>
<script>if (a < b && "</p>") window.pwned = 7;</script>
<x-shop data-id='5'>shop</x-shop><form action="/go"><input name=q><button>Go</button></form>
<iframe src="https://evil.example/"></iframe><style>body{display:none}</style>
<table><tr><td align=center>1<td>2</table></div><math><mi>x</math>
<base href="https://evil.example/"><textarea></p></textarea> 1 < 2
</BODY>
</html>
`;
  const write = (text) => execFileSync("setpriv", ["--reuid", USER, "--regid", USER, "--clear-groups", "sh", "-c", 'cat >"$1"', "sh", at], { input: text });
  const saved = () => readFileSync(at, "utf8");
  const editor = `${home}/html-editor?dir=public_html&file=page.html`;
  const mark = (words) => page.evaluate((w) => {
    const all = document.createTreeWalker(document.querySelector(".page"), NodeFilter.SHOW_TEXT);
    while (all.nextNode()) {
      const i = all.currentNode.data.indexOf(w);
      if (i < 0) continue;
      document.querySelector(".page").focus();
      getSelection().setBaseAndExtent(all.currentNode, i, all.currentNode, i + w.length);
      return new Promise((r) => setTimeout(r, 50));
    }
    throw new Error(`no ${w}`);
  }, words);
  const save = async () => {
    await press("button", "Save");
    await message();
    return saved();
  };
  write(PAGE);
  await open(`${home}/files?dir=public_html`);
  await press("button", "More page.html");
  await go("link", "Edit as a page");
  await page.waitForSelector(".page:not([hidden])");
  await inspect("HTML editor");
  is("nothing ran, nothing was loaded", await page.evaluate(() => [window.pwned ?? null, document.querySelectorAll(".page :is(script, style, iframe, img, svg, form, input, base, [onclick], [id])").length]), [null, 0]);
  is("a dangerous style stays out", await page.$eval(".page p", (e) => e.getAttribute("style")), "color: rgb(200, 0, 0);");
  is("saved without a change, the file is the same", (await save()) === PAGE, true);
  await mark("two");
  await page.keyboard.type("2 < 3");
  is("typing changes only that", (await save()) === PAGE.replace("<b>two</b>", "<b>2 &lt; 3</b>"), true);
  await page.keyboard.down("Control");
  await page.keyboard.press("z");
  await page.keyboard.up("Control");
  is("undo", (await save()) === PAGE, true);
  await press("button", "Redo");
  has("redo", await save(), "2 &lt; 3");
  await press("button", "Undo");
  await mark("three");
  await press("button", "Bold");
  has("bold", await save(), "<b>three");
  await press("button", "Undo");
  await mark("three");
  await choose("Size", "32px");
  has("size", await save(), '<span style="font-size: 32px;">three');
  await press("button", "Undo");
  await mark("three");
  await press("button", "Align in the middle");
  has("the page's own style stays", await save(), '<p onclick="window.pwned=2" style="position:fixed; background:url(https://evil.example/x); color: rgb(200, 0, 0); text-align: center">');
  await press("button", "Undo");
  await mark("Bar");
  await choose("Kind of text", "h2");
  has("another kind keeps names", await save(), '<h2 id="top" class="big">Caf&eacute; &amp; Bar &unknown; caf\u00e9</h2>');
  await press("button", "Undo");
  is("and back", (await save()) === PAGE, true);
  await mark("three");
  await press("button", "Link to an address or a file");
  await type("Address (optional)", "javascript:alert(1)");
  await press("button", "Insert");
  await page.waitForSelector("dialog [role=alert]:not([hidden])");
  await type("Address (optional)", "/a?b=1&c=2");
  await press("button", "Insert");
  await done();
  has("a link", await save(), '<a href="/a?b=1&amp;c=2">three');
  await press("button", "Find and replace");
  await type("Find", "caf");
  await type("Replace with", "TEA");
  await press("button", "Replace all");
  is("found in upper and lower case", await message(), "2 places replaced.");
  has("replaced", await save(), "TEA\u00e9 &amp; Bar &unknown; TEA\u00e9");
  await inspect("HTML editor with a search");
  await mark("Unclosed");
  await press("button", "Add a table");
  await press("button", "Insert");
  await done();
  has("a table after the paragraph", await save(), "link</a>\n<table><thead><tr><th>");
  await press("button", "Add a video");
  await type("Address of the video", "https://youtu.be/dQw4w9WgXcQ");
  await press("button", "Insert");
  await done();
  has("a video", await save(), '<iframe src="https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ"');
  await mark("link");
  await page.evaluate(() => {
    const data = new DataTransfer();
    data.setData("text/plain", "<i>plain</i>");
    data.setData("text/html", "<img src=x onerror=window.pwned=8>");
    document.querySelector(".page").dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  });
  has("only text is pasted", await save(), "&lt;i&gt;plain&lt;/i&gt;");
  await press("button", "Source text");
  await inspect("HTML editor, source text");
  await page.$eval(".editor textarea", (e) => (e.value = '<h1>New</h1><img src="a.png" onerror="window.pwned=9">'));
  await press("button", "Page view");
  is("from the source to the page", await page.$eval(".page", (e) => e.textContent), "NewPicture: a.png");
  is("saves all of it", await save(), '<h1>New</h1><img src="a.png" onerror="window.pwned=9">');
  write("<div>".repeat(60000));
  await open(editor);
  has("a page that cannot be shown", await alertText(), "cannot be shown");
  is("is there as text", (await page.$eval(".editor textarea", (e) => e.value)).length, 300000);
  is("still nothing ran", await page.evaluate(() => window.pwned ?? null), null);
  quiet("HTML editor");
}

if (wants("domains")) {
  section("Another name for a domain");
  uapi("Park/park", { domain: "csalias.example" });
  await open(`${home}/domains`);
  await press("button", "Rename csalias.example");
  await inspect("rename a domain");
  await type("New domain", "cstwo.example");
  await press("button", "Rename");
  await page.waitForSelector("dialog [role=alert]:not([hidden])");
  has("a domain of somebody else", await page.$eval("dialog [role=alert]", (e) => e.textContent), "exists already");
  await type("New domain", "csnew.example");
  await press("button", "Rename");
  await done();
  has("it is said", await message(), "csalias.example is csnew.example now.");
  has("the list has it", await text(), "csnew.example");
  await press("button", "Rename csone.example");
  has("the main domain has a warning", await page.$eval("dialog", (e) => e.textContent), "Tell your provider");
  await type("New domain", "csmain.example");
  await press("button", "Rename");
  await page.waitForFunction(() => !document.querySelector("dialog[open]"), { timeout: 60000 });
  is("the main domain too", uapi("DomainInfo/list_domains").main_domain, "csmain.example");
  await inspect("after another main domain");
  uapi("Domain/rename_domain", { domain: "csmain.example", new_domain: "csone.example" });
  await open(`${home}/domains`);
  has("still signed in", await text(), "csone.example");
  quiet("another name");
}

if (wants("dns")) {
  section("DNS and the route to the visitor");
  await open(`${home}/track-dns`);
  await inspect("DNS and route");
  await type("Domain", "csone.example");
  await press("button", "Look up");
  await page.waitForFunction(() => document.querySelector("main").textContent.includes("127.0.0.1"));
  await type("Domain", "no good name");
  await press("button", "Look up");
  await page.waitForSelector("main [role=alert]:not([hidden])");
  ok("a bad name is refused", !(await alertText()).includes("<"));
  await press("button", "Show the way");
  await page.waitForSelector("main table");
  const row = await page.$eval("main table tbody tr", (e) => e.textContent);
  has("the way to this browser", row, "127.0.0.1");
  await inspect("DNS and route with a way");
  quiet("DNS and route");
}

await finish();
