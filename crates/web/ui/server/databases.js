import { button, code, el, link, note, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { checkDatabase } from "../shared/database-check.js";
import { openLinks } from "../shared/database-links.js";

const KINDS = { mysql: "MariaDB", postgresql: "PostgreSQL" };
const views = { databases: memory({ inAddress: true }), users: memory(), unowned: memory() };

const account = { name: t("server.databases.account"), value: (r) => r.cpuser, show: (r) => link(r.cpuser, screenAt("account", { user: r.cpuser })) };
const kind = { name: t("server.databases.kind"), value: (r) => KINDS[r.engine] };

const everything = area(async () => {
  const [databases, users, hosts, servers] = await Promise.all([
    whm("list_databases"),
    whm("list_database_users"),
    whm("panelkeel_database_hosts"),
    whm("panelkeel_database_servers"),
  ]);
  const active = servers.data.servers.find((s) => s.active);
  return [
    !active.local && note("info", t("server.databases.elsewhere", { host: active.host })),
    section(
      t("server.databases.databases"),
      {},
      table(
        {
          name: t("server.databases.databases"),
          rows: databases.data.payload,
          empty: empty(t("server.databases.none")),
          find: t("server.databases.find"),
          columns: [
            { name: t("server.databases.database"), value: (d) => d.name, show: (d) => code(d.name) },
            account,
            kind,
            { name: t("dblinks.contents"), value: () => "", show: (d) => openLinks(d.engine, d.name, d.cpuser) },
          ],
          actions: (d) => [d.engine === "mysql" && button(t("server.databases.check"), () => check(d), { about: d.name })].filter(Boolean),
        },
        views.databases,
      ),
    ),
    section(
      t("server.databases.users"),
      {},
      table(
        {
          name: t("server.databases.users"),
          rows: users.data.payload,
          empty: empty(t("server.databases.nousers")),
          find: t("server.databases.finduser"),
          columns: [{ name: t("server.databases.user"), value: (u) => u.name, show: (u) => code(u.name) }, account, kind],
          actions: (u) => [button(t("server.databases.password"), () => password(u), { about: u.name })],
        },
        views.users,
      ),
    ),
    unowned(),
    section(
      t("server.databases.hosts"),
      { about: t("server.databases.hostsabout"), actions: button(t("server.databases.changehosts"), () => changeHosts(hosts.data.hosts)) },
      hosts.data.hosts.length > 0
        ? el("ul", {}, hosts.data.hosts.map((h) => el("li", {}, code(h))))
        : empty(t("server.databases.nohosts")),
    ),
  ];
});

/** Apart, because only this part needs the database server to answer. */
const unowned = () =>
  area(async () => {
    const free = (await whm("panelkeel_unowned_databases")).data;
    return section(
      t("server.databases.unowned"),
      {
        about: t("server.databases.unownedabout"),
        actions: free.databases.length + free.users.length > 0 && button(t("server.databases.give"), () => give(free)),
      },
      table(
        {
          name: t("server.databases.unowned"),
          rows: [
            ...free.databases.map((name) => ({ name, what: t("server.databases.isdatabase") })),
            ...free.users.map((name) => ({ name, what: t("server.databases.isuser") })),
          ],
          empty: empty(t("server.databases.nounowned")),
          columns: [
            { name: t("server.databases.objectname"), value: (r) => r.name, show: (r) => code(r.name) },
            { name: t("server.databases.kind"), value: (r) => r.what },
          ],
        },
        views.unowned,
      ),
    );
  });

const check = ({ name: database, cpuser: user }) =>
  checkDatabase(database, async (repair) => (await whm("panelkeel_check_database", { user, database, repair: repair ? 1 : 0 })).data.messages);

const numbered = (key, values) => Object.fromEntries(values.map((v, i) => [`${key}-${i}`, v]));

function give({ databases, users }) {
  const boxes = (kind, title, names) =>
    names.length > 0 &&
    el("fieldset", {}, el("legend", {}, title), el("div", { class: "checks" }, names.map((n) => field({ name: `${kind} ${n}`, label: n, kind: "checkbox" }))));
  ask({
    title: t("server.databases.give"),
    text: t("server.databases.givetext"),
    fields: [
      { name: "account", label: t("server.databases.account"), kind: "code", required: true },
      boxes("database", t("server.databases.databases"), databases),
      boxes("user", t("server.databases.users"), users),
    ].filter(Boolean),
    submit: t("server.databases.give"),
    run: async ({ account: user, ...v }) => {
      const chosen = (kind, names) => names.filter((n) => v[`${kind} ${n}`]);
      const lists = { ...numbered("database", chosen("database", databases)), ...numbered("database_user", chosen("user", users)) };
      if (Object.keys(lists).length === 0) throw new Error(t("server.databases.choose"));
      await whm("panelkeel_adopt_databases", { user, ...lists });
      say(t("server.databases.given", { account: user }));
      return everything.reload;
    },
  });
}

function changeHosts(old) {
  ask({
    title: t("server.databases.hosts"),
    text: t("server.databases.hostsabout"),
    fields: [{ name: "hosts", label: t("server.databases.hostlist"), kind: "textarea", value: old.join("\n"), hint: t("server.databases.hosthint") }],
    submit: t("server.databases.savehosts"),
    run: async ({ hosts }) => {
      await whm("panelkeel_set_database_hosts", numbered("host", hosts.split(/\s+/).filter(Boolean)));
      say(t("server.databases.hostssaved"));
      return everything.reload;
    },
  });
}

function password({ name: user, cpuser, engine }) {
  ask({
    title: t("server.databases.passwordtitle", { user }),
    text: t("server.databases.passwordtext", { account: cpuser }),
    fields: [{ name: "password", label: t("kit.newpassword"), kind: "newpassword", required: true, least: 5 }],
    submit: t("server.databases.password"),
    run: async (v) => {
      await whm(`set_${engine}_password`, { user, password: v.password });
      say(t("server.databases.passwordset", { user }));
    },
  });
}

show(everything);
