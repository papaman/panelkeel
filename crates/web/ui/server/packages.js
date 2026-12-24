import { button, el, limit, may, megabytes, number, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { area, empty, main, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { listNames } from "../shared/features.js";

/** The parameters of `addpkg` that are limits, with the documented defaults, and the key in `listpkgs`. */
const MAIN = [
  ["quota", "QUOTA", "10240", "disk"],
  ["maxsql", "MAXSQL", "", "databases"],
];
const MORE = [
  ["bwlimit", "BWLIMIT", "1048576", "bandwidth"],
  ["maxaddon", "MAXADDON", "0", "addon"],
  ["maxsub", "MAXSUB", "", "sub"],
  ["maxpark", "MAXPARK", "0", "parked"],
  ["maxftp", "MAXFTP", "", "ftp"],
  ["maxpop", "MAXPOP", "", "mail"],
  ["max_emailacct_quota", "MAX_EMAILACCT_QUOTA", "1024", "mailbox"],
  ["MAX_EMAIL_PER_HOUR", "MAX_EMAIL_PER_HOUR", "", "mailhour"],
  ["maxlst", "MAXLST", "", "lists"],
];

/** Some resellers may not leave a limit away. The number of messages is the only one that this never concerns. */
const NAMED = { quota: "allow-unlimited-disk-pkgs", bwlimit: "allow-unlimited-bw-pkgs", MAX_EMAIL_PER_HOUR: "" };
const mustLimit = ([parameter]) => NAMED[parameter] !== "" && !may(NAMED[parameter] ?? "allow-unlimited-pkgs");

const view = memory();
const adds = () => may("add-pkg") && button(t("server.packages.create"), () => edit(), { kind: "main" });
const all = area(async () => {
  const [packages, accounts] = await Promise.all([whm("listpkgs"), may("list-accts") && whm("listaccts", { want: "plan" })]);
  const using = (name) => (accounts ? accounts.data.acct.filter((a) => a.plan === name).length : 0);
  const amount = (key, format) => ({
    value: (p) => (p[key] === "unlimited" ? Infinity : Number(p[key])),
    show: (p) => limit(p[key], format),
    number: true,
  });
  return [
    table(
      {
        name: t("server.packages.name"),
        rows: packages.data.pkg,
        empty: empty(t("server.packages.none"), adds()),
        find: t("server.packages.find"),
        create: adds(),
        columns: [
          { name: t("server.packages.label"), value: (p) => p.name },
          { name: t("server.packages.disk"), ...amount("QUOTA", megabytes) },
          { name: t("server.packages.databases"), ...amount("MAXSQL", number) },
          { name: t("server.packages.shell"), value: (p) => t(p.HASSHELL === "y" ? "kit.yes" : "kit.no") },
          { name: t("server.features.list"), value: (p) => p.FEATURELIST },
          accounts && { name: t("server.packages.accounts"), value: (p) => using(p.name), show: (p) => number(using(p.name)), number: true },
        ].filter(Boolean),
        actions: (p) => [
          button(t("server.packages.all"), () => details(p), { about: p.name }),
          changeable(p.name) && button(t("server.packages.edit"), () => edit(p), { about: p.name }),
          changeable(p.name) && button(t("server.packages.delete"), () => remove(p.name, using(p.name)), { about: p.name, kind: "danger" }),
        ],
      },
      view,
    ),
  ];
});

/** Resellers change only their own packages, which have their name in front. */
const changeable = (name) => may("all") || (may("edit-pkg") && name.startsWith(`${main.dataset.user}_`));

const inMegabytes = ["quota", "bwlimit", "max_emailacct_quota"];
const label = ([parameter, , , text]) => t(`server.packages.limits.${text}`) + (inMegabytes.includes(parameter) ? ` ${t("server.packages.mb")}` : "");

function details(p) {
  const rows = [...MAIN, ...MORE].map(([parameter, key, , text]) => {
    const format = inMegabytes.includes(parameter) ? megabytes : number;
    return el("div", {}, el("dt", {}, t(`server.packages.limits.${text}`)), el("dd", {}, limit(p[key], format)));
  });
  showDialog({ title: p.name, content: el("dl", { class: "facts" }, rows) });
}

/** Makes a package, or changes one. */
async function edit(p) {
  const list = p?.FEATURELIST ?? "default";
  // Whoever may not make packages may not see the lists either.
  const lists = may("add-pkg") ? await listNames(list).catch(() => [list]) : [list];
  const now = (l) => (p ? (p[l[1]] === "unlimited" ? "" : p[l[1]]) : l[2]);
  // What is unlimited already can stay so.
  const needed = (l) => mustLimit(l) && !(p && now(l) === "");
  const one = (l) => field({ name: l[0], label: label(l), kind: "number", min: 0, value: now(l), required: needed(l) });
  ask({
    title: p ? t("server.packages.edittitle", { name: p.name }) : t("server.packages.create"),
    text: [t([...MAIN, ...MORE].some(needed) ? "server.packages.limitstext" : "server.packages.createtext"), p && t("server.packages.edittext")],
    fields: [
      !p && { name: "name", label: t("server.packages.label"), required: true, most: 64 },
      ...MAIN.map(one),
      { name: "featurelist", label: t("server.features.list"), kind: "select", options: lists, value: list, hint: t("server.packages.featurehint") },
      { name: "hasshell", label: t("server.packages.shellfield"), kind: "checkbox", value: p?.HASSHELL === "y", hint: t("server.packages.shellhint") },
      el("details", { open: MORE.some(needed) }, el("summary", {}, t("server.packages.more")), el("p", { class: "hint" }, t("server.packages.morehint")), MORE.map(one)),
    ],
    submit: t(p ? "server.packages.save" : "server.packages.create"),
    run: async (v) => {
      const limits = Object.fromEntries([...MAIN, ...MORE].map(([name]) => [name, v[name] || "unlimited"]));
      const values = { name: p?.name ?? v.name, ...limits, featurelist: v.featurelist, hasshell: v.hasshell ? 1 : 0 };
      const { data } = await whm(p ? "editpkg" : "addpkg", values);
      say(t(p ? "server.packages.changed" : "server.packages.created", { name: data.pkg }));
      return all.reload;
    },
  });
}

function remove(name, accounts) {
  if (accounts) return say(t("server.packages.inuse", { name }), "info");
  ask({
    title: t("server.packages.deletetitle", { name }),
    text: t("server.packages.deletetext"),
    submit: t("server.packages.delete"),
    danger: true,
    run: async () => {
      await whm("killpkg", { pkgname: name });
      say(t("server.packages.deleted", { name }));
      return all.reload;
    },
  });
}

show(all);
