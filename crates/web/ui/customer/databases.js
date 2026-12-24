import { button, bytes, code, el, limit, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask, askTyped } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { checkDatabase } from "../shared/database-check.js";
import { openLinks } from "../shared/database-links.js";

/** The 18 documented privileges. */
const PRIVILEGES = [
  "SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP", "INDEX", "REFERENCES", "CREATE TEMPORARY TABLES",
  "LOCK TABLES", "CREATE VIEW", "SHOW VIEW", "CREATE ROUTINE", "ALTER ROUTINE", "EXECUTE", "EVENT", "TRIGGER",
];

const views = { databases: memory(), users: memory() };
let rules, databases, users;

const everything = area(async () => {
  let server, most;
  [rules, databases, users, server, most] = await Promise.all([
    uapi("Mysql/get_restrictions"),
    uapi("Mysql/list_databases"),
    uapi("Mysql/list_users"),
    uapi("Mysql/get_server_information"),
    uapi("Variables/get_user_information", { name: "maximum_databases" }),
  ]);
  return [
    section(
      t("customer.databases.databases"),
      {
        about: t("customer.databases.used", { used: databases.length, most: limit(most.maximum_databases) }),
        actions: button(t("customer.databases.create"), createDatabase, { kind: "main" }),
      },
      table(
        {
          name: t("customer.databases.databases"),
          rows: databases,
          empty: empty(t("customer.databases.nodatabases")),
          find: t("customer.databases.finddatabase"),
          columns: [
            { name: t("customer.databases.database"), value: (d) => d.database, show: (d) => code(d.database) },
            { name: t("customer.databases.size"), value: (d) => d.disk_usage, show: (d) => bytes(d.disk_usage), number: true },
            { name: t("customer.databases.access"), value: (d) => d.users.join(" "), show: accessOf, wide: true },
            { name: t("dblinks.contents"), value: () => "", show: (d) => openLinks("mysql", d.database) },
          ],
          actions: (d) => [
            button(t("customer.databases.give"), () => access(d.database), { about: d.database }),
            button(t("customer.databases.check"), () => check(d.database), { about: d.database }),
            button(t("customer.databases.rename"), () => rename("database", d.database), { about: d.database }),
            button(t("customer.databases.delete"), () => removeDatabase(d.database), { about: d.database, kind: "danger" }),
          ],
        },
        views.databases,
      ),
    ),
    section(
      t("customer.databases.users"),
      { about: t("customer.databases.usersabout"), actions: button(t("customer.databases.createuser"), createUser, { kind: "main" }) },
      table(
        {
          name: t("customer.databases.users"),
          rows: users,
          empty: empty(t("customer.databases.nousers")),
          find: t("customer.databases.finduser"),
          columns: [
            { name: t("customer.databases.user"), value: (u) => u.user, show: (u) => code(u.user) },
            { name: t("customer.databases.canuse"), value: (u) => u.databases.join(" "), show: (u) => codes(u.databases), wide: true },
          ],
          actions: (u) => [
            button(t("customer.databases.password"), () => password(u.user), { about: u.user }),
            button(t("customer.databases.rename"), () => rename("user", u.user), { about: u.user }),
            button(t("customer.databases.delete"), () => removeUser(u.user), { about: u.user, kind: "danger" }),
          ],
        },
        views.users,
      ),
    ),
    section(
      t("customer.databases.connect"),
      { about: t("customer.databases.connectabout") },
      el("p", {}, t("customer.databases.host"), " ", code(server.host), " ", el("span", { class: "hint" }, t("customer.databases.version", { version: server.version }))),
    ),
  ];
});

const codes = (names) => (names.length ? el("ul", { class: "plain" }, names.map((n) => el("li", {}, code(n)))) : t("customer.databases.nobody"));

/** The users of a database. Each opens its privileges. */
function accessOf(d) {
  if (!d.users.length) return t("customer.databases.nobody");
  const one = (user) => el("li", {}, button(user, () => access(d.database, user), { kind: "quiet code", about: t("customer.databases.changefor", { database: d.database }) }));
  return el("ul", { class: "plain" }, d.users.map(one));
}

const prefix = () => rules.prefix ?? "";
const nameField = (label, most, value = "") => ({
  name: "name",
  label,
  value,
  kind: "code",
  required: true,
  most: most ? most - prefix().length : undefined,
  hint: prefix() && t("customer.databases.prefix", { prefix: prefix() }),
});
const full = (name) => (name.startsWith(prefix()) ? name : prefix() + name);

function createDatabase() {
  ask({
    title: t("customer.databases.create"),
    fields: [nameField(t("customer.databases.databasename"), rules.max_database_name_length)],
    submit: t("customer.databases.create"),
    run: async ({ name }) => {
      await uapi("Mysql/create_database", { name: full(name) });
      say(t(users.length ? "customer.databases.created" : "customer.databases.creatednouser", { name: full(name) }));
      return everything.reload;
    },
  });
}

function createUser() {
  const none = [["", t("customer.databases.later")]];
  ask({
    title: t("customer.databases.createuser"),
    fields: [
      nameField(t("customer.databases.username"), rules.max_username_length),
      { name: "password", label: t("kit.password"), kind: "newpassword", required: true, least: 5, hint: t("customer.databases.passwordhint") },
      databases.length > 0 && {
        name: "database",
        label: t("customer.databases.givenow"),
        kind: "select",
        options: [...none, ...databases.map((d) => d.database)],
        hint: t("customer.databases.givenowhint"),
      },
    ],
    submit: t("customer.databases.createuser"),
    run: async ({ name, password: secret, database }) => {
      await uapi("Mysql/create_user", { name: full(name), password: secret });
      say(t("customer.databases.usercreated", { name: full(name) }));
      if (database) {
        try {
          await uapi("Mysql/set_privileges_on_database", { user: full(name), database, privileges: "ALL PRIVILEGES" });
        } catch (error) {
          // The user exists by now, so trying again must not fail with “already exists”.
          say(t("customer.databases.noaccess", { name: full(name), reason: error.message }), "bad");
        }
      }
      return everything.reload;
    },
  });
}

function checks(chosen) {
  const all = chosen.includes("ALL PRIVILEGES") || PRIVILEGES.every((p) => chosen.includes(p));
  const boxes = PRIVILEGES.map((p) => field({ name: p, label: p, kind: "checkbox", value: all || chosen.includes(p) }));
  const inputs = boxes.map((b) => b.querySelector("input"));
  const whole = field({ name: "all", label: t("customer.databases.all"), kind: "checkbox", value: all });
  const master = whole.querySelector("input");
  master.addEventListener("change", () => inputs.forEach((i) => (i.checked = master.checked)));
  inputs.forEach((i) => i.addEventListener("change", () => (master.checked = inputs.every((x) => x.checked))));
  return el("fieldset", {}, el("legend", {}, t("customer.databases.privileges")), whole, el("div", { class: "checks" }, boxes));
}

/** What a user may do with a database. Without a user, asks for one first. */
async function access(database, user) {
  if (!user) {
    const free = users.filter((u) => !u.databases.includes(database)).map((u) => u.user);
    if (!free.length) return say(t(users.length ? "customer.databases.everybody" : "customer.databases.nousers"), "info");
    return edit(database, free, ["ALL PRIVILEGES"]);
  }
  try {
    edit(database, [user], await uapi("Mysql/get_privileges_on_database", { database, user }), true);
  } catch (error) {
    say(error.message, "bad");
  }
}

function edit(database, choices, chosen, existing = false) {
  ask({
    title: t(existing ? "customer.databases.changetitle" : "customer.databases.givetitle", { user: choices[0], database }),
    text: existing ? t("customer.databases.nonetext") : undefined,
    fields: [!existing && { name: "user", label: t("customer.databases.user"), kind: "select", options: choices, required: true }, checks(chosen)],
    submit: t("customer.databases.save"),
    run: async (values) => {
      const user = existing ? choices[0] : values.user;
      const wanted = PRIVILEGES.filter((p) => values[p]);
      if (!wanted.length && !existing) throw new Error(t("customer.databases.atleastone"));
      if (wanted.length) {
        const privileges = wanted.length === PRIVILEGES.length ? "ALL PRIVILEGES" : wanted.join(",");
        await uapi("Mysql/set_privileges_on_database", { user, database, privileges });
      } else {
        await uapi("Mysql/revoke_access_to_database", { user, database });
      }
      say(t(wanted.length ? "customer.databases.saved" : "customer.databases.revoked", { user, database }));
      return everything.reload;
    },
  });
}

function rename(kind, old) {
  const user = kind === "user";
  const short = old.startsWith(prefix()) ? old.slice(prefix().length) : old;
  ask({
    title: t("customer.databases.renametitle", { name: old }),
    text: t(user ? "customer.databases.renameuser" : "customer.databases.renamedatabase"),
    fields: [nameField(t("customer.databases.newname"), user ? rules.max_username_length : rules.max_database_name_length, short)],
    submit: t("customer.databases.rename"),
    run: async ({ name }) => {
      await uapi(`Mysql/rename_${kind}`, { oldname: old, newname: full(name) });
      say(t("customer.databases.renamed", { old, name: full(name) }));
      return everything.reload;
    },
  });
}

function removeDatabase(name) {
  askTyped({
    word: name,
    title: t("customer.databases.deletetitle", { name }),
    text: t("customer.databases.deletetext"),
    submit: t("customer.databases.delete"),
    run: async () => {
      await uapi("Mysql/delete_database", { name });
      say(t("customer.databases.deleted", { name }));
      return everything.reload;
    },
  });
}

function removeUser(name) {
  ask({
    title: t("customer.databases.deletetitle", { name }),
    text: t("customer.databases.deleteusertext"),
    submit: t("customer.databases.delete"),
    danger: true,
    run: async () => {
      await uapi("Mysql/delete_user", { name });
      say(t("customer.databases.deleted", { name }));
      return everything.reload;
    },
  });
}

function password(user) {
  ask({
    title: t("customer.databases.passwordtitle", { user }),
    text: t("customer.databases.passwordtext"),
    fields: [{ name: "password", label: t("kit.newpassword"), kind: "newpassword", required: true, least: 5 }],
    submit: t("customer.databases.password"),
    run: async (v) => {
      await uapi("Mysql/set_password", { user, password: v.password });
      say(t("customer.databases.passwordset", { user }));
    },
  });
}

const check = (name) =>
  checkDatabase(name, async (repair) =>
    (await uapi(`Mysql/${repair ? "repair" : "check"}_database`, { name })).map((r) => ({ table: r.table, kind: r.msg_type, text: r.msg_text })));

show(everything);
