import { badge, button, code, el, link, note, t } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { field, form } from "../kit/form.js";
import { area, empty, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailbox, mailHost, noServer } from "../shared/mail.js";

const PARTS = [
  ["$header_from:", t("customer.filters.from")],
  ["$header_subject:", t("customer.filters.subject")],
  ["$header_to:", t("customer.filters.to")],
  ["foranyaddress $h_to:,$h_cc:,$h_bcc:", t("customer.filters.recipient")],
  ["$reply_address:", t("customer.filters.reply")],
  ["$message_body", t("customer.filters.body")],
  ["$message_headers", t("customer.filters.header")],
  ["$h_List-Id:", t("customer.filters.listid")],
  ["$h_X-Spam-Status:", t("customer.filters.spamstatus")],
  ["$h_x-Spam-Bar:", t("customer.filters.spambar")],
  ["$h_x-Spam-Score:", t("customer.filters.spamscore")],
  ["not delivered", t("customer.filters.undelivered")],
  ["error_message", t("customer.filters.error")],
];
const MATCHES = [
  ["contains", t("customer.filters.contains")],
  ["does not contain", t("customer.filters.containsnot")],
  ["is", t("customer.filters.is")],
  ["begins", t("customer.filters.begins")],
  ["does not begin", t("customer.filters.beginsnot")],
  ["ends", t("customer.filters.ends")],
  ["does not end", t("customer.filters.endsnot")],
  ["matches", t("customer.filters.matches")],
  ["does not match", t("customer.filters.matchesnot")],
  ["is above", t("customer.filters.above")],
  ["is not above", t("customer.filters.abovenot")],
  ["is below", t("customer.filters.below")],
  ["is not below", t("customer.filters.belownot")],
];
const ACTIONS = [
  ["save", t("customer.filters.save")],
  ["deliver", t("customer.filters.deliver")],
  ["discard", t("customer.filters.discard")],
  ["fail", t("customer.filters.fail")],
  ["finish", t("customer.filters.finish")],
  // Programs run as the account, so they are not for the owner of one mailbox.
  !mailbox && ["pipe", t("customer.filters.pipe")],
].filter(Boolean);
/** These parts are a question of their own. */
const ALONE = ["not delivered", "error_message"];
const word = (list, key) => list.find(([k]) => k.toLowerCase() === key.toLowerCase())?.[1] ?? key;
/** Mail that is saved there is gone. */
const NOWHERE = "/dev/null";
const kindOf = (a) => (a.action === "save" && a.dest === NOWHERE ? "discard" : a.action);

let user, scope, filters;
const view = memory();

const all = area(async () => {
  const [host, account, boxes] = await Promise.all([
    mailHost(),
    mailbox ? { user: "" } : uapi("Variables/get_user_information", { name: ["user", "home"] }),
    mailbox ? [] : uapi("Email/list_pops", { skip_main: 1 }),
  ]);
  user = account;
  const names = boxes.map((m) => m.email);
  scope = mailbox || (names.includes(query("mailbox")) ? query("mailbox") : user.user);
  filters = await uapi("Email/list_filters", { account: scope });
  const wanted = query("filter");
  if (wanted) return editor(filters.find((f) => f.filtername === wanted));
  if (query("new")) return editor();

  const choice = field({ name: "mailbox", label: t("customer.filters.scope"), kind: "select", options: [[user.user, t("customer.filters.whole")], ...names], value: scope });
  choice.querySelector("select").addEventListener("change", (event) => {
    history.replaceState(null, "", at(event.target.value));
    view.page = 0;
    all.reload();
  });
  const create = () => el("a", { class: "button main", href: at(scope, { new: 1 }) }, t("customer.filters.create"));
  return [
    noServer(host),
    !mailbox && choice,
    el("p", { class: "about" }, t(scope === user.user ? "customer.filters.wholeabout" : "customer.filters.boxabout")),
    table(
      {
        name: t("customer.filters.name"),
        rows: filters.map((f, i) => ({ ...f, place: i })),
        empty: empty(t("customer.filters.none"), create()),
        find: t("customer.filters.find"),
        create: create(),
        columns: [
          { name: t("customer.filters.filter"), value: (f) => f.filtername, sort: (f) => f.place, show: (f) => link(f.filtername, at(scope, { filter: f.filtername })) },
          { name: t("customer.filters.if"), value: (f) => ifs(f).join(" "), show: (f) => lines(ifs(f)), wide: true },
          { name: t("customer.filters.then"), value: (f) => thens(f).join(" "), show: (f) => lines(thens(f)), wide: true },
          {
            name: t("customer.filters.state"),
            value: (f) => t(f.enabled ? "customer.filters.on" : "customer.filters.off"),
            show: (f) => (f.enabled ? badge("good", t("customer.filters.on")) : badge("info", t("customer.filters.off"))),
          },
        ],
        actions: (f) => [
          f.place > 0 && button(t("customer.filters.up"), () => up(f.place), { about: f.filtername }),
          button(t(f.enabled ? "customer.filters.turnoff" : "customer.filters.turnon"), () => turn(f), { about: f.filtername }),
          button(t("customer.filters.delete"), () => remove(f.filtername), { about: f.filtername, kind: "danger" }),
        ],
      },
      view,
    ),
    filters.length > 0 && tryOut(),
  ];
});

const at = (box, more = {}) => screenAt("filters", { ...(box !== user.user && box !== mailbox && { mailbox: box }), ...more });
const lines = (texts) => el("ul", { class: "plain" }, texts.map((x) => el("li", {}, x)));

function ifs(f) {
  return f.rules.map((r, i) => {
    const what = word(PARTS, r.part);
    const rule = ALONE.includes(r.part) ? what : t("customer.filters.rule", { part: what, match: word(MATCHES, r.match), value: r.val });
    const joined = i === 0 ? null : f.rules[i - 1].opt;
    return joined ? t(joined === "and" ? "customer.filters.andrule" : "customer.filters.orrule", { rule }) : rule;
  });
}

/** In webmail, folders have the names that the inbox shows, and nobody learns where the account is. */
const ownFolders = mailbox && `mail/${mailbox.split("@").reverse().join("/")}/`;
const inMailbox = (path) => {
  const start = path.indexOf(`/${ownFolders}`);
  return start < 0 ? path : path.slice(start + 1 + ownFolders.length).replace(/^\.|\/$/g, "").replaceAll(".", " / ");
};
/** Something else can only come from the account, and the server says whether it may stay. */
const toPath = (name) => name.startsWith("/") ? name : `${ownFolders}.${name.split("/").map((part) => part.trim()).join(".")}`;
const short = (path) => (mailbox ? inMailbox(path) : path.startsWith(`${user.home}/`) ? path.slice(user.home.length + 1) : path);
const thens = (f) =>
  f.actions.map((a) => {
    const kind = kindOf(a);
    const what = word(ACTIONS, kind);
    return a.dest && kind !== "discard" ? t("customer.filters.action", { action: what, to: short(a.dest) }) : what;
  });

async function quietly(work, text) {
  try {
    await work();
    say(text);
  } catch (error) {
    say(error.message, "bad");
  }
  await all.reload();
}

const turn = (f) =>
  quietly(
    () => uapi(f.enabled ? "Email/disable_filter" : "Email/enable_filter", { account: scope, filtername: f.filtername }),
    t(f.enabled ? "customer.filters.nowoff" : "customer.filters.nowon", { name: f.filtername }),
  );

function up(place) {
  const names = filters.map((f) => f.filtername);
  [names[place - 1], names[place]] = [names[place], names[place - 1]];
  const order = Object.fromEntries(names.map((n, i) => [`filter${i + 1}`, n]));
  return quietly(() => uapi("Email/reorder_filters", { mailbox: scope, ...order }), t("customer.filters.moved", { name: names[place - 1] }));
}

function remove(name) {
  ask({
    title: t("customer.filters.deletetitle", { name }),
    text: t("customer.filters.deletetext"),
    submit: t("customer.filters.delete"),
    danger: true,
    run: async () => {
      await uapi("Email/delete_filter", { account: scope, filtername: name });
      say(t("customer.filters.deleted", { name }));
      return all.reload;
    },
  });
}

/** A list of field groups that can grow and shrink. At least one stays. */
function groups(title, adds, start, make) {
  const place = el("div", { class: "values" });
  let next = 0;
  const number = () =>
    [...place.children].forEach((g, i, every) => {
      g.querySelector("legend").textContent = t("customer.filters.numbered", { title, number: i + 1 });
      g.querySelector("button").hidden = every.length === 1;
      // The last condition has no next one.
      const join = g.querySelector(".join");
      if (join) join.hidden = i === every.length - 1;
    });
  const add = (value) => {
    const { fields, name } = make(value, ++next);
    const less = button(t("customer.filters.less"), () => {
      group.remove();
      number();
      more.focus();
    }, { about: name });
    const group = el("fieldset", {}, el("legend", {}), el("div", { class: "values" }, fields, el("div", { class: "row" }, less)));
    place.append(group);
    number();
    return group;
  };
  const more = button(adds, () => add().querySelector("select, input").focus());
  start.forEach(add);
  return el("div", {}, place, el("div", { class: "row" }, more));
}

function rule(r, n) {
  const id = { name: `part${n}`, label: t("customer.filters.part"), kind: "select", options: PARTS, value: PARTS.find(([k]) => k.toLowerCase() === r?.part.toLowerCase())?.[0] };
  const part = field(id);
  const rest = el(
    "div",
    { class: "values" },
    field({ name: `match${n}`, label: t("customer.filters.match"), kind: "select", options: MATCHES, value: r?.match }),
    field({ name: `val${n}`, label: t("customer.filters.value"), value: r?.val, most: 1000 }),
  );
  const chosen = part.querySelector("select");
  const draw = () => (rest.hidden = ALONE.includes(chosen.value));
  chosen.addEventListener("change", draw);
  draw();
  const join = field({ name: `opt${n}`, label: t("customer.filters.join"), kind: "select", options: [["or", t("customer.filters.or")], ["and", t("customer.filters.and")]], value: r?.opt === "and" ? "and" : "or" });
  join.classList.add("join");
  return { fields: el("div", { class: "values" }, part, rest, join), name: t("customer.filters.condition") };
}

const folder = () => mailbox ? "Archive" : (scope === user.user ? "mail/.Archive" : `mail/${scope.split("@")[1]}/${scope.split("@")[0]}/.Archive`);

function action(a, n) {
  const kind = a && kindOf(a);
  const chooser = field({ name: `action${n}`, label: t("customer.filters.do"), kind: "select", options: ACTIONS, value: kind });
  const select = chooser.querySelector("select");
  const place = el("div", { class: "values" });
  const wanted = {
    save: {
      kind: "code",
      label: t("customer.filters.folder"),
      hint: t(mailbox ? "webmail.filters.folderhint" : "customer.filters.folderhint"),
      // Others are stored under different names, and a period separates folders.
      ...(mailbox && { pattern: "[^.&~*\\\\\\u0080-\\uffff]*[^.&~*\\\\\\u0080-\\uffff \\/]" }),
    },
    deliver: { kind: "code", label: t("customer.filters.address") },
    pipe: { kind: "code", label: t("customer.filters.program"), hint: t("customer.filters.programhint") },
  };
  const draw = () => {
    const w = wanted[select.value];
    const value = kind === select.value ? short(a.dest) : select.value === "save" ? folder() : "";
    place.hidden = !w;
    place.replaceChildren(...(w ? [field({ ...w, name: `dest${n}`, required: true, value })] : []));
  };
  select.addEventListener("change", draw);
  draw();
  return { fields: el("div", { class: "values" }, chooser, place), name: t("customer.filters.step") };
}

function editor(f) {
  if (!f && query("filter")) throw new Error(t("customer.filters.missing"));
  const made = form({
    fields: [
      { name: "filtername", label: t("customer.filters.label"), required: true, most: 128, value: f?.filtername },
      groups(t("customer.filters.condition"), t("customer.filters.morerules"), f?.rules ?? [undefined], rule),
      groups(t("customer.filters.step"), t("customer.filters.moreactions"), f?.actions ?? [undefined], action),
    ],
    submit: f ? t("customer.filters.store") : t("customer.filters.create"),
    run: async (values) => {
      const name = values.filtername;
      if (name !== f?.filtername && filters.some((x) => x.filtername === name)) throw new Error(t("customer.filters.exists", { name }));
      const wanted = { account: scope, filtername: name, oldfiltername: f?.filtername };
      for (const [key, value] of Object.entries(values)) {
        if (key === "filtername") continue;
        // An empty value is left out on the way, which means the same.
        wanted[key] = value;
        if (mailbox && key.startsWith("dest") && values[key.replace("dest", "action")] === "save") wanted[key] = toPath(value);
        if (value === "discard" && key.startsWith("action")) [wanted[key], wanted[key.replace("action", "dest")]] = ["save", NOWHERE];
      }
      await uapi("Email/store_filter", wanted);
      location.assign(at(scope));
    },
    cancel: () => location.assign(at(scope)),
  });
  return section(f ? t("customer.filters.change", { name: f.filtername }) : t("customer.filters.create"), { about: scope === user.user ? t("customer.filters.whole") : scope }, made);
}

/** What the mail server says about how it tests, which tells nobody anything. */
const NOISE = /^\s*(Return-path copied|Sender\s+=|Recipient\s+=|Testing )/;

/** Shows what the filters would do, without a delivery. */
function tryOut() {
  const place = el("div", { role: "status" });
  const example = `From: someone@example.com\nTo: ${scope.includes("@") ? scope : `${scope}@example.com`}\nSubject: Hello\n\n`;
  return section(
    t("customer.filters.test"),
    { about: t("customer.filters.testabout") },
    form({
      fields: [{ name: "msg", label: t("customer.filters.sample"), kind: "textarea", required: true, value: example }],
      submit: t("customer.filters.go"),
      kind: "",
      run: async ({ msg }) => {
        const r = await uapi("Email/trace_filter_data", { account: scope, msg: `${msg}\n` });
        const met = r.matched_conditions.length > 0;
        place.replaceChildren(
          note(met ? "good" : "info",
            el("p", {}, t(met ? "customer.filters.met" : "customer.filters.unmet")),
            lines([...r.matched_conditions.map((c) => code(c.text)), ...r.results.filter((x) => x.text && !NOISE.test(x.text)).map((x) => code(x.text))])),
        );
      },
    }),
    place,
  );
}

show(all);
