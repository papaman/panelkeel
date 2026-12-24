import { badge, button, code, el, many, may, note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { field, form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailDomains, mailHost, noServer } from "../shared/mail.js";

/** What each kind needs: name of the column, whether it must be there, and words in a first line that mean it. */
const KINDS = {
  mailboxes: [
    ["address", true, /e-?mail|address|user|name|login/i],
    ["password", true, /pass/i],
    ["quota", false, /quota|size|limit|storage/i],
  ],
  forwarders: [
    ["address", true, /source|from|e-?mail|address|alias/i],
    ["target", true, /dest|target|to\b|forward/i],
  ],
};
const COLUMNS = {
  address: t("email.address"),
  password: t("kit.password"),
  quota: t("customer.import-addresses.quota"),
  target: t("customer.import-addresses.target"),
};
const MOST = 5000;

/** Lines and cells of a text with separators. Quotes can hold separators, line ends, and quotes written twice. */
function parse(text, separator) {
  const lines = [];
  let [cells, cell, quoted] = [[], "", false];
  const line = () => {
    cells.push(cell.trim());
    if (cells.some(Boolean)) lines.push(cells);
    [cells, cell] = [[], ""];
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c !== '"') cell += c;
      else if (text[i + 1] === '"') cell += text[++i];
      else quoted = false;
    } else if (c === '"' && !cell.trim()) [cell, quoted] = ["", true];
    else if (c === separator) {
      cells.push(cell.trim());
      cell = "";
    } else if (c === "\n") line();
    else if (c !== "\r") cell += c;
  }
  line();
  return lines;
}

/** The separator that the first line has most of. */
function guess(text) {
  const first = text.split("\n", 1)[0];
  return [",", ";", "\t", "|"].reduce((best, s) => (first.split(s).length > first.split(best).length ? s : best), ",");
}

const place = el("div", { class: "area", tabindex: "-1" });
let domains;

function begin() {
  place.replaceChildren(section(
    t("customer.import-addresses.file"),
    { about: t("customer.import-addresses.fileabout") },
    form({
      fields: [
        { name: "kind", label: t("customer.import-addresses.what"), kind: "select", options: [may("popaccts") && ["mailboxes", t("customer.import-addresses.mailboxes")], may("forwarders") && ["forwarders", t("customer.import-addresses.forwarders")]].filter(Boolean) },
        { name: "files", label: t("customer.import-addresses.choose"), kind: "file" },
        { name: "text", label: t("customer.import-addresses.paste"), kind: "textarea", rows: 5, example: "anna@example.com, …" },
        { name: "separator", label: t("customer.import-addresses.separator"), kind: "select", options: [["", t("customer.import-addresses.guess")], [",", ","], [";", ";"], ["tab", t("customer.import-addresses.tab")], ["|", "|"]] },
        { name: "titles", label: t("customer.import-addresses.titles"), kind: "checkbox" },
      ],
      submit: t("customer.import-addresses.next"),
      run: async ({ kind, files, text: typed, separator, titles }) => {
        const text = (files.length ? await files[0].text() : typed).replace(/^\uFEFF/, "");
        // Programs for tables have a format of their own, which is not text.
        if (text.includes("\0")) throw new Error(t("customer.import-addresses.nottext"));
        const lines = parse(text, separator === "tab" ? "\t" : separator || guess(text));
        const names = titles ? lines.shift() : [];
        if (!lines.length) throw new Error(t("customer.import-addresses.nolines"));
        if (lines.length > MOST) throw new Error(t("customer.import-addresses.toomany", { most: MOST }));
        columns(kind, lines, names ?? []);
      },
    }),
  ));
}

function columns(kind, lines, names) {
  const width = Math.max(...lines.map((l) => l.length));
  const all = Array.from({ length: width }, (_, i) => [String(i), names[i] || t("customer.import-addresses.column", { number: i + 1, example: kind === "mailboxes" && i > 0 ? "" : lines[0][i] ?? "" })]);
  const likely = (words, i) => {
    const at = names.findIndex((n) => words.test(n));
    return String(at >= 0 ? at : i < width ? i : "");
  };
  place.replaceChildren(section(
    t("customer.import-addresses.columns"),
    { about: many("customer.import-addresses.found", lines.length) },
    form({
      fields: [
        ...KINDS[kind].map(([name, needed, words], i) => ({
          name, label: COLUMNS[name], kind: "select", value: likely(words, i),
          options: needed ? all : [["", t("customer.import-addresses.nocolumn")], ...all],
          hint: name === "quota" ? t("customer.import-addresses.quotahint") : undefined,
        })),
        { name: "domain", label: t("email.domain"), kind: "select", options: domains, hint: t("customer.import-addresses.domainhint") },
      ],
      submit: t("customer.import-addresses.next"),
      cancel: begin,
      run: async (v) => {
        const rows = lines.map((l) => Object.fromEntries(KINDS[kind].map(([name]) => [name, v[name] === "" ? "" : l[Number(v[name])] ?? ""])));
        check(kind, rows.map((r) => ({ ...r, address: r.address.includes("@") ? r.address : r.address && `${r.address}@${v.domain}` })));
      },
    }),
  ));
  place.focus();
}

function check(kind, rows) {
  const seen = new Set();
  for (const r of rows) {
    r.state = wrong(kind, r, seen);
    r.skip = Boolean(r.state);
    // An address can have several forwarders.
    if (kind === "mailboxes") seen.add(r.address.toLowerCase());
  }
  const good = rows.filter((r) => !r.skip);
  const view = memory();
  const list = area(async () => table({
    name: t("customer.import-addresses.preview"),
    rows,
    empty: empty(t("customer.import-addresses.nolines")),
    find: t("customer.import-addresses.find"),
    columns: [
      { name: t("email.address"), value: (r) => r.address, show: (r) => code(r.address || "?"), wide: true },
      ...(kind === "mailboxes"
        ? [{ name: t("customer.import-addresses.quota"), value: (r) => quotaOf(r) || t("customer.import-addresses.usual") }]
        : [{ name: t("customer.import-addresses.target"), value: (r) => r.target, show: (r) => code(r.target), wide: true }]),
      { name: t("customer.import-addresses.state"), value: (r) => r.state || t("customer.import-addresses.ready"), show: (r) => (r.done ? badge("good", r.state) : r.skip ? [badge("bad", t("customer.import-addresses.not")), ` ${r.state}`] : badge("info", r.state || t("customer.import-addresses.ready"))) },
    ],
  }, view));
  const progress = el("p", { role: "status" });
  const go = button(many("customer.import-addresses.create", good.length), () => run(), { kind: "main" });
  const back = button(t("customer.import-addresses.again"), begin);
  place.replaceChildren(section(
    t("customer.import-addresses.preview"),
    { about: t("customer.import-addresses.previewabout") },
    good.length < rows.length && note("warn", many("customer.import-addresses.skipped", rows.length - good.length)),
    list,
    progress,
    el("div", { class: "row end" }, back, good.length > 0 && go),
  ));
  place.focus();

  async function run() {
    go.remove();
    back.hidden = true;
    let done = 0;
    // One after the other: each changes the same files on the server.
    for (const r of good) {
      try {
        await make(kind, r);
        [r.done, r.state] = [true, t("customer.import-addresses.made")];
        done++;
      } catch (error) {
        [r.skip, r.state] = [true, error.message];
      }
      r.password = "";
      progress.replaceChildren(t("customer.import-addresses.progress", { done, all: good.length }));
    }
    back.hidden = false;
    await list.reload();
    say(t("customer.import-addresses.progress", { done, all: good.length }), done === good.length ? "good" : "info");
  }
}

const quotaOf = (r) => (/^(0|unlimited)$/i.test(r.quota ?? "") ? t("kit.unlimited") : r.quota && `${r.quota} MB`);

/** What this file alone tells. The server checks everything again. */
function wrong(kind, r, seen) {
  const [name, domain, more] = r.address.split("@");
  if (!name || !domain || more !== undefined || /\s/.test(r.address)) return t("customer.import-addresses.badaddress");
  if (!domains.includes(domain.toLowerCase())) return t("customer.import-addresses.foreign");
  if (kind === "forwarders") return r.target ? "" : t("customer.import-addresses.notarget");
  if (!r.password) return t("customer.import-addresses.nopassword");
  if (r.quota && !/^(\d+|unlimited)$/i.test(r.quota)) return t("customer.import-addresses.badquota");
  return seen.has(r.address.toLowerCase()) ? t("customer.import-addresses.twice") : "";
}

function make(kind, r) {
  const [email, domain] = r.address.split("@");
  if (kind === "forwarders") return uapi("Email/add_forwarder", { domain, email, fwdopt: "fwd", fwdemail: r.target });
  const quota = /^unlimited$/i.test(r.quota) ? 0 : r.quota;
  return uapi("Email/add_pop", { email, domain, password: r.password, quota });
}

show(area(async () => {
  let host;
  [host, domains] = await Promise.all([mailHost(), mailDomains()]);
  begin();
  return [noServer(host), place];
}));
