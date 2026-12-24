// One transfer: what to move from the other server, how far it is, and the way back.
import { badge, button, bytes, code, el, facts, link, note, t, timeOf } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask, askTyped, show as showDialog } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { scale } from "../kit/gauge.js";
import { area, empty, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { showLog } from "../shared/backups.js";
import { stateOf } from "../shared/transfers.js";
const id = query("id");
const session = { transfer_session_id: id };
const back = el("p", { class: "back" }, link(t("server.transfer.back"), screenAt("transfers")));
const views = { items: memory(), offer: memory() };
const chosen = new Set();
let timer;
let last = "";

const STEPS = {
  pending: ["info", t("server.transfer.pending")],
  fetching: ["info", t("server.transfer.fetching")],
  restoring: ["info", t("server.transfer.restoring")],
  checking: ["info", t("server.transfer.checking")],
  done: ["good", t("server.transfer.done")],
  failed: ["bad", t("server.transfer.failed")],
  aborted: ["bad", t("server.transfer.aborted")],
  undone: ["warn", t("server.transfer.undone")],
};
const RESULTS = {
  restored: ["good", t("server.transfer.result.restored")],
  altered: ["warn", t("server.transfer.result.altered")],
  skipped: ["info", t("server.transfer.result.skipped")],
  dangerous: ["bad", t("server.transfer.result.dangerous")],
  failed: ["bad", t("server.transfer.result.failed")],
};
const isAccount = (i) => i.localuser !== "";
const isBusy = (i) => ["fetching", "restoring", "checking"].includes(i.state);

/** Runs a function of the session, and says what went wrong. */
const run = (name, params) => async () => {
  try {
    await whm(name, { ...session, ...params });
  } catch (error) {
    say(error.message, "bad");
  }
  await progress.reload();
};

// ---- the transfer ----

function signIn() {
  ask({
    title: t("server.transfer.signin"),
    text: t("server.transfer.signintext"),
    fields: [
      { name: "login", label: t("server.transfers.login"), kind: "select", options: [["password", t("kit.password")], ["api_token", t("server.transfers.token")]] },
      { name: "secret", label: t("server.transfers.secret"), kind: "password", required: true, autocomplete: "new-password", hint: t("server.transfers.secrethint") },
    ],
    submit: t("server.transfer.signin"),
    run: async ({ login, secret }) => {
      await whm("panelkeel_transfer_login", { ...session, [login]: secret });
      return async () => {
        await progress.reload();
        await offer.reload();
      };
    },
  });
}

function abort() {
  ask({
    title: t("server.transfer.aborttitle"),
    text: t("server.transfer.aborttext"),
    submit: t("server.transfer.abort"),
    danger: true,
    run: async () => {
      await whm("abort_transfer_session", session);
      return progress.reload;
    },
  });
}

function details(i) {
  const list = i.findings.map((f) => el("li", {}, badge(...RESULTS[f.result]), ` ${f.text}`));
  showDialog({
    title: t("server.transfer.detailstitle", { name: i.name }),
    content: [
      i.problem && note(i.state === "done" ? "warn" : "bad", i.problem),
      i.checked.length > 0 && el("ul", {}, i.checked.map((c) => el("li", {}, c))),
      list.length > 0 && el("ul", {}, list),
    ],
  });
}

function switchDns(i) {
  ask({
    title: t("server.transfer.switchtitle", { name: i.name }),
    text: [t("server.transfer.switchtext"), t("server.transfer.switchttl")],
    submit: t("server.transfer.switch"),
    run: async () => {
      await whm("panelkeel_transfer_switch_dns", { ...session, user: i.name });
      say(t("server.transfer.switched", { name: i.name }));
      return progress.reload;
    },
  });
}

function undo(i) {
  askTyped({
    title: t("server.transfer.undotitle", { name: i.localuser }),
    text: t("server.transfer.undotext"),
    word: i.localuser,
    submit: t("server.transfer.undo"),
    run: async () => {
      await whm("panelkeel_transfer_undo", { ...session, user: i.name });
      say(t("server.transfer.undonesaid", { name: i.localuser }));
      return async () => {
        await progress.reload();
        await offer.reload();
      };
    },
  });
}

const stateOfItem = (i) =>
  el(
    "div",
    {},
    badge(...STEPS[i.state]),
    i.state === "fetching" && i.expected_bytes > 0 && [el("p", { class: "hint" }, t("server.transfer.arrived", { bytes: bytes(i.bytes) })), scale(i.bytes, i.expected_bytes)],
    i.dns_switched === 1 && el("p", { class: "hint" }, t("server.transfer.dnsishere")),
    i.problem && el("p", { class: "hint" }, i.problem),
  );

const progress = area(async () => {
  clearTimeout(timer);
  if (!id) throw new Error(t("server.transfer.missing"));
  const [s] = (await whm("panelkeel_transfer_sessions", session)).data.sessions;
  const open = s.items.some((i) => i.state === "pending" || isBusy(i));
  if (s.state === "RUNNING") timer = setTimeout(() => progress.reload(), 3000);
  // Accounts exist now that did not before.
  if (last === "RUNNING" && s.state !== "RUNNING") offer.reload();
  last = s.state;
  const over = s.state === "ABORTED";
  return section(
    s.host,
    {
      actions: [
        !over && !s.signed_in && button(t("server.transfer.signin"), signIn, { kind: "main" }),
        !over && s.signed_in === 1 && open && s.state !== "RUNNING" && button(t("server.transfer.start"), run("start_transfer_session"), { kind: "main" }),
        s.state === "RUNNING" && button(t("server.transfer.pause"), run("pause_transfer_session")),
        !over && open && button(t("server.transfer.abort"), abort, { kind: "danger" }),
      ],
    },
    facts([
      [t("server.accounts.state"), stateOf(s)],
      [t("server.transfers.begun"), timeOf(s.create_time)],
      [t("server.transfer.trust"), t(s.unrestricted ? "kit.yes" : "kit.no")],
    ]),
    !over && !s.signed_in && note("warn", t("server.transfer.nologin")),
    table(
      {
        name: t("server.transfer.items"),
        rows: s.items,
        empty: empty(t("server.transfer.noitems")),
        find: t("server.transfer.find"),
        columns: [
          { name: t("server.transfer.what"), value: (i) => i.name, show: (i) => code(i.name) },
          {
            name: t("server.transfer.kind"),
            value: (i) => (isAccount(i) ? t(i.localuser === i.name ? "server.transfer.account" : "server.transfer.accountas", { name: i.localuser }) : t(i.module.startsWith("Package") ? "server.transfer.package" : "server.transfer.featurelist")),
          },
          { name: t("server.accounts.state"), value: (i) => STEPS[i.state][1], show: stateOfItem, wide: true },
        ],
        actions: (i) => [
          i.state === "done" && isAccount(i) && i.dns_switched === 0 && s.kind === "server" && button(t("server.transfer.switch"), () => switchDns(i), { about: i.name }),
          i.dns_switched === 1 && button(t("server.transfer.switchback"), run("panelkeel_transfer_switch_dns", { user: i.name, back: 1 }), { about: i.name }),
          (i.findings.length > 0 || i.checked.length > 0) && button(t("server.transfer.details"), () => details(i), { about: i.name }),
          i.state !== "pending" && button(t("server.transfer.log"), () => showLog("fetch_transfer_session_log", { ...session, logfile: i.log }, t("server.transfer.logtitle", { name: i.name })), { about: i.name }),
          isAccount(i) && i.exists_here === 1 && !isBusy(i) && i.dns_switched === 0 && button(t("server.transfer.undo"), () => undo(i), { about: i.name, kind: "danger" }),
        ],
      },
      views.items,
    ),
  );
});

// ---- what the other server has ----

async function add(accounts, options, there) {
  const flag = (on) => (on ? 1 : 0);
  const items = [];
  if (options.packages) {
    const here = new Set((await whm("listpkgs")).data.pkg.map((p) => p.name));
    const plans = new Set(accounts.map((a) => a.plan));
    const missing = there.items.packages.filter((p) => plans.has(p.package) && !here.has(p.package));
    const lists = new Set(missing.map((p) => p.featurelist).filter((l) => l !== "default" && l !== "disabled"));
    lists.forEach((featurelist) => items.push({ module: "FeatureListRemoteRoot", featurelist }));
    missing.forEach((p) => items.push({ module: "PackageRemoteRoot", package: p.package }));
  }
  for (const a of accounts) {
    items.push({
      module: "AccountRemoteRoot",
      user: a.user,
      localuser: a.localuser,
      skiphomedir: flag(!options.files),
      skipacctdb: flag(!options.databases),
      reseller: flag(there.remote.resellers[a.user]),
      panelkeel_switch_dns: flag(options.dns),
    });
  }
  for (const item of items) await whm("enqueue_transfer_item", { ...session, ...item });
  await whm("start_transfer_session", session);
}

const options = () => [
  { name: "files", label: t("server.transfer.withfiles"), kind: "checkbox", value: true },
  { name: "databases", label: t("server.transfer.withdatabases"), kind: "checkbox", value: true },
  { name: "packages", label: t("server.transfer.withpackages"), kind: "checkbox", value: true, hint: t("server.transfer.withpackageshint") },
  { name: "dns", label: t("server.transfer.withdns"), kind: "checkbox", hint: t("server.transfer.withdnshint") },
];

function renamed(a, there) {
  ask({
    title: t("server.transfer.renametitle", { name: a.user }),
    text: t("server.transfer.renametext"),
    fields: [{ name: "localuser", label: t("server.transfer.newname"), kind: "code", required: true, most: 16 }, ...options()],
    submit: t("server.transfer.move"),
    run: async ({ localuser, ...rest }) => {
      await add([{ ...a, localuser }], rest, there);
      return progress.reload;
    },
  });
}

const conflict = { user: t("server.transfer.usertaken"), domain: t("server.transfer.domaintaken") };

const offer = area(async () => {
  if (!id) return null;
  const [s] = (await whm("panelkeel_transfer_sessions", session)).data.sessions;
  if (s.kind !== "server" || s.state === "ABORTED" || !s.signed_in) return null;
  const there = (await whm("retrieve_transfer_session_remote_analysis", session)).data;
  const taken = (a) => there.remote.conflicts[a.user] ?? [];
  const free = there.items.accounts.filter((a) => taken(a).length === 0);
  chosen.forEach((user) => free.some((a) => a.user === user) || chosen.delete(user));
  const pick = (a) => {
    if (taken(a).length > 0) return code(a.user);
    const box = el("input", { type: "checkbox", "aria-label": t("server.transfer.choose", { name: a.user }), on: { change: () => (box.checked ? chosen.add(a.user) : chosen.delete(a.user)) } });
    box.checked = chosen.has(a.user);
    return el("div", { class: "row" }, box, code(a.user));
  };
  const all = () => {
    const every = chosen.size === free.length;
    free.forEach((a) => (every ? chosen.delete(a.user) : chosen.add(a.user)));
    list.querySelectorAll("tbody input[type=checkbox]").forEach((box) => (box.checked = !every));
  };
  const list = el(
    "div",
    {},
    table(
      {
        name: t("server.transfer.offer"),
        rows: there.items.accounts,
        empty: empty(t("server.transfer.nooffer")),
        find: t("server.accounts.find"),
        create: free.length > 1 && button(t("server.transfer.all"), all),
        columns: [
          { name: t("server.accounts.user"), value: (a) => a.user, show: pick },
          { name: t("server.accounts.domain"), value: (a) => a.domain, wide: true },
          { name: t("server.accounts.package"), value: (a) => a.plan },
          { name: t("server.accounts.owner"), value: (a) => a.owner, show: (a) => code(a.owner) },
          { name: t("server.accounts.disk"), value: (a) => a.size, show: (a) => bytes(a.size), number: true },
          { name: t("server.transfer.here"), value: (a) => taken(a).map((c) => conflict[c]).join(" ") || t("server.transfer.free") },
        ],
        actions: (a) => !taken(a).includes("domain") && button(t("server.transfer.rename"), () => renamed(a, there), { about: a.user }),
      },
      views.offer,
    ),
  );
  return section(
    t("server.transfer.offer"),
    { about: t("server.transfer.offerabout") },
    list,
    free.length > 0 &&
      form({
        fields: options(),
        submit: t("server.transfer.movechosen"),
        run: async (values) => {
          if (chosen.size === 0) throw new Error(t("server.transfer.nochoice"));
          await add(free.filter((a) => chosen.has(a.user)), values, there);
          chosen.clear();
          list.querySelectorAll("tbody input[type=checkbox]").forEach((box) => (box.checked = false));
          await progress.reload();
          progress.scrollIntoView({ block: "start" });
        },
      }),
  );
});

show(back, progress, offer);
