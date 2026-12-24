import { badge, button, bytes, el, link, may, megabytes, note, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { bar, scale } from "../kit/gauge.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { forMany } from "../shared/many.js";
import { picker } from "../shared/websites.js";

const view = memory({ sort: 2, down: true });

/** This month and the eleven before it. */
function months() {
  const name = new Intl.DateTimeFormat(document.documentElement.lang, { month: "long", year: "numeric" });
  const now = new Date();
  return Array.from({ length: 12 }, (_, back) => {
    const at = new Date(now.getFullYear(), now.getMonth() - back, 1);
    return [`${at.getFullYear()}-${at.getMonth() + 1}`, name.format(at)];
  });
}

const when = picker({ name: "month", label: t("server.bandwidth.month"), options: months(), changed: () => list.reload() });

const list = area(async () => {
  const [year, month] = when.value().split("-");
  const { acct } = (await whm("showbw", { year, month })).data;
  return table(
    {
      name: t("server.bandwidth.name"),
      rows: acct,
      empty: empty(t("server.bandwidth.none")),
      find: t("server.bandwidth.find"),
      columns: [
        { name: t("server.bandwidth.domain"), value: (a) => a.maindomain, show: (a) => link(a.maindomain, screenAt("account", { user: a.user })), wide: true },
        { name: t("frame.user"), value: (a) => a.user },
        { name: t("server.bandwidth.used"), value: (a) => a.totalbytes, show: (a) => [bytes(a.totalbytes), a.limit > 0 && scale(a.totalbytes, a.limit)].filter(Boolean) },
        { name: t("server.bandwidth.limit"), value: (a) => a.limit || Infinity, show: (a) => [a.limit ? bytes(a.limit) : t("kit.unlimited"), a.limit > 0 && a.totalbytes >= a.limit && badge("bad", t("server.bandwidth.over"))].filter(Boolean), number: true },
      ],
      actions: (a) => [
        a.bwusage.length > 0 && button(t("server.bandwidth.websites"), () => websites(a), { about: a.maindomain }),
        may("limit-bandwidth") && button(t("server.bandwidth.change"), () => change(a), { about: a.maindomain }),
      ].filter(Boolean),
    },
    view,
  );
});

function websites(a) {
  const most = Math.max(...a.bwusage.map((w) => w.usage));
  showDialog({
    title: a.maindomain,
    content: table({
      name: t("server.bandwidth.websites"),
      rows: a.bwusage,
      columns: [
        { name: t("websites.website"), value: (w) => w.domain, show: (w) => [w.domain, Boolean(w.deleted) && el("p", { class: "hint" }, t("server.bandwidth.removed"))].filter(Boolean), wide: true },
        { name: t("server.bandwidth.used"), value: (w) => w.usage, show: (w) => [bytes(w.usage), bar(w.usage, most)] },
      ],
    }, memory({ sort: 1, down: true })),
  });
}

function change(a) {
  ask({
    title: t("server.bandwidth.changetitle", { user: a.user }),
    text: t("server.bandwidth.changetext"),
    fields: [{ name: "limit", label: t("server.bandwidth.megabytes"), kind: "number", min: 1, value: a.limit ? a.limit / 1048576 : "", hint: t("server.bandwidth.hint") }],
    submit: t("websites.save"),
    run: async ({ limit }) => {
      await whm("limitbw", { user: a.user, bwlimit: limit || "unlimited" });
      say(t("server.bandwidth.changed", { user: a.user, limit: limit ? megabytes(limit) : t("kit.unlimited") }));
      return refresh;
    },
  });
}

/** Websites that are closed until the month ends. */
const closed = area(async () => {
  const { users } = (await whm("panelkeel_over_traffic")).data;
  if (!users.length) return null;
  return note("warn", el("p", {}, t("server.bandwidth.closed", { users: users.join(", ") })), may("limit-bandwidth") && button(t("server.bandwidth.open"), async () => {
    try {
      const opened = (await whm("panelkeel_reopen_websites")).data.users;
      say(t("server.bandwidth.opened", { users: opened.join(", ") }));
    } catch (error) {
      say(error.message, "bad");
    }
    await closed.reload();
  }));
});

/** Accounts whose limit is not the one of their package. */
const others = area(async () => {
  const [accounts, packages, traffic] = await Promise.all([whm("listaccts", { want: "user,domain,plan" }), whm("listpkgs"), whm("showbw")]);
  const limits = new Map(packages.data.pkg.map((p) => [p.name, p.BWLIMIT === "unlimited" ? 0 : Number(p.BWLIMIT)]));
  const now = new Map(traffic.data.acct.map((a) => [a.user, a.limit / 1048576]));
  const rows = accounts.data.acct.filter((a) => limits.has(a.plan) && now.has(a.user) && now.get(a.user) !== limits.get(a.plan));
  if (!rows.length) return null;
  const shown = (mb) => (mb ? megabytes(mb) : t("kit.unlimited"));
  const reset = (which) => async () => {
    await forMany(which.map((a) => a.user), (user) => whm("limitbw", { user, bwlimit: limits.get(which.find((a) => a.user === user).plan) || "unlimited" }));
    await refresh();
  };
  return section(
    t("server.bandwidth.others"),
    { about: t("server.bandwidth.othersabout"), actions: rows.length > 1 && button(t("server.bandwidth.resetall"), reset(rows)) },
    table({
      name: t("server.bandwidth.others"),
      rows,
      columns: [
        { name: t("server.bandwidth.domain"), value: (a) => a.domain },
        { name: t("server.accounts.package"), value: (a) => a.plan },
        { name: t("server.bandwidth.limit"), value: (a) => now.get(a.user) || Infinity, show: (a) => shown(now.get(a.user)), number: true },
        { name: t("server.bandwidth.ofpackage"), value: (a) => limits.get(a.plan) || Infinity, show: (a) => shown(limits.get(a.plan)), number: true },
      ],
      actions: (a) => button(t("server.bandwidth.reset"), reset([a]), { about: a.domain }),
    }),
  );
});

const resets = may("limit-bandwidth") && may("list-pkgs") && may("list-accts");
const refresh = () => Promise.all([list.reload(), closed.reload(), resets && others.reload()]);

show(closed, when.box, list, resets && others);
