import { badge, button, el, link, t } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, path, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

/** Websites are here, so it is where people want to begin. */
const here = query("dir").split("/").filter((p) => p && p !== ".").join("/") || "public_html";
const at = (dir) => screenAt("folders", { dir });
const view = memory();
const visitors = memory();
const LISTS = [
  ["inherit", t("customer.folders.lists.inherit")],
  ["disabled", t("customer.folders.lists.disabled")],
  ["standard", t("customer.folders.lists.standard")],
  ["fancy", t("customer.folders.lists.fancy")],
];
const listText = (kind) => LISTS.find(([k]) => k === kind)?.[1] ?? kind;

function way() {
  const parts = here.split("/");
  return path(t("customer.folders.path"), parts.map((name, i) => [name, at(parts.slice(0, i + 1).join("/"))]));
}

const everything = area(async () => {
  const dir = here;
  const [around, lists, users] = await Promise.all([
    uapi("DirectoryPrivacy/list_directories", { dir }),
    uapi("DirectoryIndexes/list_directories", { dir }),
    uapi("DirectoryPrivacy/list_users", { dir }),
  ]);
  const now = around.current.state;
  const kinds = new Map(lists.children.map((c) => [c.path, c.state.index_type]));
  const rows = around.children.map((c) => ({ ...c.state, name: c.path.split("/").at(-1), list: kinds.get(c.path) }));
  const list = lists.current.state.index_type;
  return [
    way(),
    section(
      t("customer.folders.password"),
      {
        about: t("customer.folders.passwordabout"),
        actions: now.protected
          ? [button(t("customer.folders.rename"), () => protect(now)), button(t("customer.folders.open"), () => open(), { kind: "danger" })]
          : button(t("customer.folders.protect"), () => protect(), { kind: "main" }),
      },
      el("p", {}, now.protected ? badge("good", t("customer.folders.protected")) : badge("info", t("customer.folders.free")),
        now.protected ? ` ${t("customer.folders.called", { name: now.auth_name })}` : ` ${t("customer.folders.freetext")}`),
    ),
    (now.protected || users.length > 0) && section(
      t("customer.folders.visitors"),
      { about: t("customer.folders.visitorsabout"), actions: button(t("customer.folders.add"), () => visitor(), { kind: users.length ? "" : "main" }) },
      table(
        {
          name: t("customer.folders.visitors"),
          rows: users,
          empty: empty(t("customer.folders.novisitors")),
          find: t("customer.folders.findvisitor"),
          columns: [{ name: t("customer.folders.user"), value: (u) => u }],
          actions: (u) => [
            button(t("customer.folders.newpassword"), () => visitor(u), { about: u }),
            button(t("customer.folders.delete"), () => remove(u), { about: u, kind: "danger" }),
          ],
        },
        visitors,
      ),
    ),
    section(
      t("customer.folders.list"),
      { about: t("customer.folders.listabout"), actions: button(t("customer.folders.change"), () => change(list)) },
      el("p", {}, listText(list)),
    ),
    section(
      t("customer.folders.inside"),
      {},
      table(
        {
          name: t("customer.folders.inside"),
          rows,
          empty: empty(t("customer.folders.nofolders")),
          find: t("customer.folders.findfolder"),
          columns: [
            { name: t("customer.folders.folder"), value: (r) => r.name, show: (r) => link(r.name, at(`${here}/${r.name}`)), wide: true },
            {
              name: t("customer.folders.password"),
              value: (r) => t(r.protected ? "customer.folders.protected" : "customer.folders.nothing"),
              show: (r) => (r.protected ? badge("good", t("customer.folders.protected")) : t("customer.folders.nothing")),
            },
            { name: t("customer.folders.list"), value: (r) => listText(r.list) },
          ],
        },
        view,
      ),
    ),
  ];
});

function protect(now) {
  ask({
    title: t(now ? "customer.folders.rename" : "customer.folders.protect"),
    text: !now && t("customer.folders.protecttext"),
    fields: [{ name: "authname", label: t("customer.folders.realm"), required: true, value: now?.auth_name, hint: t("customer.folders.namehint") }],
    submit: t(now ? "customer.folders.save" : "customer.folders.protect"),
    run: async (v) => {
      await uapi("DirectoryPrivacy/configure_directory_protection", { ...v, dir: here, enabled: 1 });
      say(t(now ? "customer.folders.saved" : "customer.folders.protecteddone"));
      return everything.reload;
    },
  });
}

function open() {
  ask({
    title: t("customer.folders.opentitle"),
    text: t("customer.folders.opentext"),
    submit: t("customer.folders.open"),
    danger: true,
    run: async () => {
      await uapi("DirectoryPrivacy/configure_directory_protection", { dir: here, enabled: 0 });
      say(t("customer.folders.opened"));
      return everything.reload;
    },
  });
}

function visitor(user) {
  ask({
    title: user ? t("customer.folders.newpasswordfor", { user }) : t("customer.folders.add"),
    fields: [
      !user && { name: "user", label: t("customer.folders.user"), kind: "code", required: true },
      { name: "password", label: t("kit.password"), kind: "newpassword", required: true },
    ],
    submit: t(user ? "customer.folders.save" : "customer.folders.add"),
    run: async (v) => {
      await uapi("DirectoryPrivacy/add_user", { user, ...v, dir: here });
      say(t(user ? "customer.folders.passwordsaved" : "customer.folders.added", { user: user ?? v.user }));
      return everything.reload;
    },
  });
}

function remove(user) {
  ask({
    title: t("customer.folders.deletetitle", { user }),
    text: t("customer.folders.deletetext"),
    submit: t("customer.folders.delete"),
    danger: true,
    run: async () => {
      await uapi("DirectoryPrivacy/delete_user", { user, dir: here });
      say(t("customer.folders.deleted", { user }));
      return everything.reload;
    },
  });
}

function change(value) {
  ask({
    title: t("customer.folders.list"),
    fields: [{ name: "type", label: t("customer.folders.shown"), kind: "select", value, options: LISTS }],
    submit: t("customer.folders.save"),
    run: async (v) => {
      await uapi("DirectoryIndexes/set_indexing", { ...v, dir: here });
      say(t("customer.folders.saved"));
      return everything.reload;
    },
  });
}

show(everything);
