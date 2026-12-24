import { badge, button, dateOf, el, facts, link, may, note, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, path, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const here = query("dir").split("/").filter((p) => p && p !== ".").join("/") || "public_html";
const at = (dir) => screenAt("leech-protection", { dir });
const view = memory();
const over = memory();
const closed = memory();
const ACTIONS = [
  ["close", t("customer.leech-protection.close")],
  ["redirect", t("customer.leech-protection.redirect")],
  ["tell", t("customer.leech-protection.tell")],
];

function way() {
  const parts = here.split("/");
  return path(t("customer.leech-protection.path"), parts.map((name, i) => [name, at(parts.slice(0, i + 1).join("/"))]));
}

const everything = area(async () => {
  const [now, around, passwords] = await Promise.all([
    uapi("PanelKeelFiles/get_leech_protection", { dir: here }),
    uapi("DirectoryProtection/list_directories", { dir: here }),
    may("webprotect") && uapi("DirectoryPrivacy/list_directories", { dir: here }),
  ]);
  const secret = new Map((passwords ? passwords.children : []).map((c) => [c.path, c.state.protected]));
  const rows = around.children.map((c) => ({ name: c.path.split("/").at(-1), on: c.state.has_leech_protection, secret: secret.get(c.path) }));
  return [
    way(),
    section(
      t("customer.leech-protection.watch"),
      {
        about: t("customer.leech-protection.watchabout"),
        actions: now.enabled
          ? [button(t("customer.leech-protection.change"), () => change(now)), button(t("customer.leech-protection.stop"), stop, { kind: "danger" })]
          : now.protected && button(t("customer.leech-protection.start"), () => change(now), { kind: "main" }),
      },
      el("p", {}, now.enabled ? badge("good", t("customer.leech-protection.on")) : badge("info", t("customer.leech-protection.off"))),
      now.enabled && facts([
        [t("customer.leech-protection.logins"), String(now.logins)],
        [t("customer.leech-protection.action"), ACTIONS.find(([a]) => a === now.action)?.[1]],
        now.url && [t("customer.leech-protection.url"), now.url],
        [t("customer.leech-protection.email"), now.email || t("customer.leech-protection.nomessage")],
      ].filter(Boolean)),
      !now.protected && note("info", t("customer.leech-protection.protectfirst")),
      !now.protected && may("webprotect") && el("p", {}, link(t("customer.leech-protection.folders"), screenAt("folders", { dir: here }))),
    ),
    now.over.length > 0 && section(
      t("customer.leech-protection.now"),
      {},
      table({
        name: t("customer.leech-protection.now"),
        rows: now.over,
        columns: [
          { name: t("customer.leech-protection.user"), value: (r) => r.user },
          { name: t("customer.leech-protection.until"), value: (r) => r.until, show: (r) => `${dateOf(r.until)} ${timeOf(r.until)}` },
        ],
      }, over),
    ),
    now.closed.length > 0 && section(
      t("customer.leech-protection.closed"),
      { about: t("customer.leech-protection.closedabout") },
      table({
        name: t("customer.leech-protection.closed"),
        rows: now.closed,
        columns: [{ name: t("customer.leech-protection.user"), value: (u) => u }],
        actions: (u) => may("webprotect") ? [button(t("customer.leech-protection.newpassword"), () => reopen(u), { about: u })] : [],
      }, closed),
    ),
    section(
      t("customer.leech-protection.inside"),
      {},
      table({
        name: t("customer.leech-protection.inside"),
        rows,
        empty: empty(t("customer.leech-protection.nofolders")),
        find: t("customer.leech-protection.find"),
        columns: [
          { name: t("customer.leech-protection.folder"), value: (r) => r.name, show: (r) => link(r.name, at(`${here}/${r.name}`)), wide: true },
          passwords && {
            name: t("customer.leech-protection.password"),
            value: (r) => t(r.secret ? "customer.leech-protection.protected" : "customer.leech-protection.none"),
          },
          {
            name: t("customer.leech-protection.state"),
            value: (r) => t(r.on ? "customer.leech-protection.on" : "customer.leech-protection.off"),
            show: (r) => (r.on ? badge("good", t("customer.leech-protection.on")) : t("customer.leech-protection.off")),
          },
        ].filter(Boolean),
      }, view),
    ),
  ];
});

function change(now) {
  ask({
    title: t("customer.leech-protection.watch"),
    text: t("customer.leech-protection.watchabout"),
    fields: [
      { name: "logins", label: t("customer.leech-protection.logins"), kind: "number", min: 1, max: 1000, required: true, value: now.logins || 4, hint: t("customer.leech-protection.loginshint") },
      { name: "action", label: t("customer.leech-protection.action"), kind: "select", value: now.action || "close", options: ACTIONS },
      { name: "url", label: t("customer.leech-protection.url"), kind: "url", value: now.url, hint: t("customer.leech-protection.urlhint") },
      { name: "email", label: t("customer.leech-protection.email"), kind: "email", value: now.email, hint: t("customer.leech-protection.emailhint") },
    ],
    submit: t("customer.leech-protection.save"),
    run: async ({ logins, action, url, email }) => {
      const more = { ...(action === "redirect" && { url }), ...(email && { email }) };
      await uapi("PanelKeelFiles/set_leech_protection", { dir: here, logins, action, ...more });
      say(t("customer.leech-protection.saved"));
      return everything.reload;
    },
  });
}

function stop() {
  ask({
    title: t("customer.leech-protection.stoptitle"),
    text: t("customer.leech-protection.stoptext"),
    submit: t("customer.leech-protection.stop"),
    danger: true,
    run: async () => {
      await uapi("PanelKeelFiles/delete_leech_protection", { dir: here });
      say(t("customer.leech-protection.stopped"));
      return everything.reload;
    },
  });
}

function reopen(user) {
  ask({
    title: t("customer.leech-protection.newpasswordfor", { user }),
    fields: [{ name: "password", label: t("kit.password"), kind: "newpassword", required: true }],
    submit: t("customer.leech-protection.save"),
    run: async ({ password }) => {
      await uapi("DirectoryPrivacy/add_user", { dir: here, user, password });
      say(t("customer.leech-protection.passwordsaved", { user }));
      return everything.reload;
    },
  });
}

show(everything);
