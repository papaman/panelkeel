import { button, bytes, code, el, limit, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask, askTyped } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { openLinks } from "../shared/database-links.js";

const views = { databases: memory(), users: memory() };
let rules, databases, users;

const everything = area(async () => {
  let most;
  [rules, databases, users, most] = await Promise.all([
    uapi("Postgresql/get_restrictions"),
    uapi("Postgresql/list_databases"),
    uapi("Postgresql/list_users"),
    uapi("Variables/get_user_information", { name: "maximum_databases" }),
  ]);
  return [
    section(
      t("customer.postgresql.databases"),
      {
        about: t("customer.postgresql.used", { used: databases.length, most: limit(most.maximum_databases) }),
        actions: button(t("customer.postgresql.create"), createDatabase, { kind: "main" }),
      },
      table(
        {
          name: t("customer.postgresql.databases"),
          rows: databases,
          empty: empty(t("customer.postgresql.nodatabases")),
          find: t("customer.postgresql.finddatabase"),
          columns: [
            { name: t("customer.postgresql.database"), value: (d) => d.database, show: (d) => code(d.database) },
            { name: t("customer.postgresql.size"), value: (d) => d.disk_usage, show: (d) => bytes(d.disk_usage), number: true },
            { name: t("customer.postgresql.access"), value: (d) => d.users.join(" "), show: accessOf, wide: true },
            { name: t("dblinks.contents"), value: () => "", show: (d) => openLinks("postgresql", d.database) },
          ],
          actions: (d) => [
            button(t("customer.postgresql.give"), () => give(d), { about: d.database }),
            button(t("customer.postgresql.rename"), () => renameDatabase(d.database), { about: d.database }),
            button(t("customer.postgresql.delete"), () => removeDatabase(d.database), { about: d.database, kind: "danger" }),
          ],
        },
        views.databases,
      ),
    ),
    section(
      t("customer.postgresql.users"),
      { about: t("customer.postgresql.usersabout"), actions: button(t("customer.postgresql.createuser"), createUser, { kind: "main" }) },
      table(
        {
          name: t("customer.postgresql.users"),
          rows: users.map((user) => ({ user, databases: databases.filter((d) => d.users.includes(user)).map((d) => d.database) })),
          empty: empty(t("customer.postgresql.nousers")),
          find: t("customer.postgresql.finduser"),
          columns: [
            { name: t("customer.postgresql.user"), value: (u) => u.user, show: (u) => code(u.user) },
            {
              name: t("customer.postgresql.canuse"),
              value: (u) => u.databases.join(" "),
              show: (u) => (u.databases.length ? el("ul", { class: "plain" }, u.databases.map((d) => el("li", {}, code(d)))) : t("customer.postgresql.nothing")),
              wide: true,
            },
          ],
          actions: (u) => [
            button(t("customer.postgresql.password"), () => password(u.user), { about: u.user }),
            button(t("customer.postgresql.rename"), () => renameUser(u.user), { about: u.user }),
            button(t("customer.postgresql.delete"), () => removeUser(u.user), { about: u.user, kind: "danger" }),
          ],
        },
        views.users,
      ),
    ),
    section(
      t("customer.postgresql.connect"),
      { about: t("customer.postgresql.connectabout") },
      el("p", {}, t("customer.postgresql.host"), " ", code("localhost")),
    ),
  ];
});

/** The users of a database. Each can lose its access. */
function accessOf(d) {
  if (!d.users.length) return t("customer.postgresql.nobody");
  const one = (user) =>
    el("li", {}, button(user, () => take(d.database, user), { kind: "quiet code", about: t("customer.postgresql.takefrom", { database: d.database }) }));
  return el("ul", { class: "plain" }, d.users.map(one));
}

const prefix = () => rules.prefix ?? "";
const full = (name) => (name.startsWith(prefix()) ? name : prefix() + name);
const short = (name) => (name.startsWith(prefix()) ? name.slice(prefix().length) : name);
const nameField = (label, most, value = "") => ({
  name: "name",
  label,
  value,
  kind: "code",
  required: true,
  most: most ? most - prefix().length : undefined,
  hint: prefix() && t("customer.postgresql.prefix", { prefix: prefix() }),
});
const secretField = (label, hint) => ({ name: "password", label, kind: "newpassword", required: true, least: 5, hint });

function createDatabase() {
  ask({
    title: t("customer.postgresql.create"),
    fields: [nameField(t("customer.postgresql.databasename"), rules.max_database_name_length)],
    submit: t("customer.postgresql.create"),
    run: async ({ name }) => {
      await uapi("Postgresql/create_database", { name: full(name) });
      say(t(users.length ? "customer.postgresql.created" : "customer.postgresql.creatednouser", { name: full(name) }));
      return everything.reload;
    },
  });
}

function createUser() {
  ask({
    title: t("customer.postgresql.createuser"),
    fields: [
      nameField(t("customer.postgresql.username"), rules.max_username_length),
      secretField(t("kit.password"), t("customer.postgresql.passwordhint")),
      databases.length > 0 && {
        name: "database",
        label: t("customer.postgresql.givenow"),
        kind: "select",
        options: [["", t("customer.postgresql.later")], ...databases.map((d) => d.database)],
      },
    ],
    submit: t("customer.postgresql.createuser"),
    run: async ({ name, password: secret, database }) => {
      const user = full(name);
      await uapi("Postgresql/create_user", { name: user, password: secret });
      say(t("customer.postgresql.usercreated", { name: user }));
      if (database) {
        try {
          await uapi("Postgresql/grant_all_privileges", { user, database });
        } catch (error) {
          // The user exists by now, so trying again must not fail with “already exists”.
          say(t("customer.postgresql.noaccess", { name: user, reason: error.message }), "bad");
        }
      }
      return everything.reload;
    },
  });
}

function give(d) {
  const free = users.filter((u) => !d.users.includes(u));
  if (!free.length) return say(t(users.length ? "customer.postgresql.everybody" : "customer.postgresql.nousers"), "info");
  ask({
    title: t("customer.postgresql.givetitle", { database: d.database }),
    text: t("customer.postgresql.givetext"),
    fields: [{ name: "user", label: t("customer.postgresql.user"), kind: "select", options: free, required: true }],
    submit: t("customer.postgresql.give"),
    run: async ({ user }) => {
      await uapi("Postgresql/grant_all_privileges", { user, database: d.database });
      say(t("customer.postgresql.given", { user, database: d.database }));
      return everything.reload;
    },
  });
}

function take(database, user) {
  ask({
    title: t("customer.postgresql.taketitle", { user, database }),
    text: t("customer.postgresql.taketext"),
    submit: t("customer.postgresql.take"),
    danger: true,
    run: async () => {
      await uapi("Postgresql/revoke_all_privileges", { user, database });
      say(t("customer.postgresql.taken", { user, database }));
      return everything.reload;
    },
  });
}

function renameDatabase(old) {
  ask({
    title: t("customer.postgresql.renametitle", { name: old }),
    text: t("customer.postgresql.renamedatabase"),
    fields: [nameField(t("customer.postgresql.newname"), rules.max_database_name_length, short(old))],
    submit: t("customer.postgresql.rename"),
    run: async ({ name }) => {
      await uapi("Postgresql/rename_database", { oldname: old, newname: full(name) });
      say(t("customer.postgresql.renamed", { old, name: full(name) }));
      return everything.reload;
    },
  });
}

/** The server mixes the name into the stored password, so a new name needs a new password. */
function renameUser(old) {
  ask({
    title: t("customer.postgresql.renametitle", { name: old }),
    text: t("customer.postgresql.renameuser"),
    fields: [nameField(t("customer.postgresql.newname"), rules.max_username_length, short(old)), secretField(t("kit.newpassword"))],
    submit: t("customer.postgresql.rename"),
    run: async ({ name, password: secret }) => {
      await uapi("Postgresql/rename_user", { oldname: old, newname: full(name), password: secret });
      say(t("customer.postgresql.renamed", { old, name: full(name) }));
      return everything.reload;
    },
  });
}

function removeDatabase(name) {
  askTyped({
    word: name,
    title: t("customer.postgresql.deletetitle", { name }),
    text: t("customer.postgresql.deletetext"),
    submit: t("customer.postgresql.delete"),
    run: async () => {
      await uapi("Postgresql/delete_database", { name });
      say(t("customer.postgresql.deleted", { name }));
      return everything.reload;
    },
  });
}

function removeUser(name) {
  ask({
    title: t("customer.postgresql.deletetitle", { name }),
    text: t("customer.postgresql.deleteusertext"),
    submit: t("customer.postgresql.delete"),
    danger: true,
    run: async () => {
      await uapi("Postgresql/delete_user", { name });
      say(t("customer.postgresql.deleted", { name }));
      return everything.reload;
    },
  });
}

function password(user) {
  ask({
    title: t("customer.postgresql.passwordtitle", { user }),
    text: t("customer.postgresql.passwordtext"),
    fields: [secretField(t("kit.newpassword"))],
    submit: t("customer.postgresql.password"),
    run: async (v) => {
      await uapi("Postgresql/set_password", { user, password: v.password });
      say(t("customer.postgresql.passwordset", { user }));
    },
  });
}

show(everything);
