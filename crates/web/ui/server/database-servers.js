// Database servers on other machines, and which one gets the new databases.
import { badge, button, code, el, number, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const address = (s) => (s.local ? t("server.database-servers.here") : s.port === 3306 ? s.host : `${s.host}, ${s.port}`);

function state(s) {
  if (s.active) return badge("good", t("server.database-servers.active"));
  if (s.local) return null;
  if (!s.version) return badge("info", t("server.database-servers.untested"));
  return s.supported ? badge("info", t("server.database-servers.ready")) : badge("bad", t("server.database-servers.unusable"));
}

const everything = area(async () => {
  const [servers, change] = await Promise.all([
    whm("panelkeel_database_servers"),
    whm("remote_mysql_monitor_profile_activation"),
  ]);
  const last = change.data.last_job_details;
  return section(
    t("server.database-servers.servers"),
    {
      about: t("server.database-servers.serversabout"),
      actions: [
        button(t("server.database-servers.add"), () => edit(), { kind: "main" }),
        button(t("server.database-servers.addssh"), addOverSsh),
      ],
    },
    table(
      {
        name: t("server.database-servers.servers"),
        rows: servers.data.servers,
        empty: empty(t("server.database-servers.none")),
        columns: [
          { name: t("server.database-servers.profile"), value: (s) => s.name, show: (s) => el("div", {}, s.name, s.note && !s.local && el("p", { class: "hint" }, s.note)) },
          { name: t("server.database-servers.address"), value: address, show: (s) => (s.local ? address(s) : code(address(s))) },
          { name: t("server.database-servers.version"), value: (s) => s.version, show: (s) => (s.version ? `MariaDB ${s.version}` : "") },
          { name: t("server.database-servers.databases"), value: (s) => s.databases, show: (s) => number(s.databases) },
          { name: t("server.database-servers.state"), value: (s) => (s.active ? 0 : 1), show: state },
        ],
        actions: (s) => [
          !s.active && button(t("server.database-servers.use"), () => use(s), { about: s.name }),
          button(t("server.database-servers.test"), () => test(s), { about: s.name }),
          !s.local && button(t("server.database-servers.edit"), () => edit(s), { about: s.name }),
          !s.local && !s.active && button(t("server.database-servers.remove"), () => remove(s), { about: s.name, kind: "danger" }),
        ].filter(Boolean),
      },
      view,
    ),
    last && el("p", { class: "hint" }, t(last.status === "DONE" ? "server.database-servers.lastdone" : "server.database-servers.lastfailed", { name: last.profile_name, time: timeOf(last.start_time) })),
  );
});

async function test({ name }) {
  try {
    await whm("remote_mysql_validate_profile", { name });
    say(t("server.database-servers.tested", { name }));
  } catch (error) {
    say(error.message, "bad");
  }
  await everything.reload();
}

function use({ name, local }) {
  ask({
    title: t("server.database-servers.usetitle", { name }),
    text: [t("server.database-servers.usetext"), t("server.database-servers.usehidden"), !local && t("server.database-servers.usenetwork")].filter(Boolean),
    submit: t("server.database-servers.use"),
    run: async () => {
      await whm("remote_mysql_initiate_profile_activation", { name });
      say(t("server.database-servers.used", { name }));
      return everything.reload;
    },
  });
}

/** A new profile, or changes of an old one. The password is never shown again. */
function edit(old) {
  ask({
    title: old ? t("server.database-servers.edittitle", { name: old.name }) : t("server.database-servers.add"),
    text: old ? null : t("server.database-servers.addtext"),
    fields: [
      !old && { name: "name", label: t("server.database-servers.profile"), required: true, hint: t("server.database-servers.profilehint") },
      { name: "mysql_host", label: t("server.database-servers.host"), kind: "code", required: true, value: old?.host },
      { name: "mysql_port", label: t("server.database-servers.port"), kind: "number", required: true, value: old?.port ?? 3306 },
      { name: "mysql_user", label: t("server.database-servers.user"), kind: "code", required: true, value: old?.user, hint: t("server.database-servers.userhint") },
      { name: "mysql_pass", label: t("kit.password"), kind: "password", required: !old, autocomplete: "new-password", hint: old && t("server.database-servers.keephint") },
      { name: "setup_via", label: t("server.database-servers.note"), value: old?.note },
    ].filter(Boolean),
    submit: t("server.database-servers.save"),
    run: async (v) => {
      const given = Object.fromEntries(Object.entries(v).filter(([, value]) => value !== ""));
      if (old) await whm("remote_mysql_update_profile", { name: old.name, ...given });
      else await whm("remote_mysql_create_profile", given);
      const name = old?.name ?? v.name;
      return () => test({ name });
    },
  });
}

function addOverSsh() {
  ask({
    title: t("server.database-servers.addssh"),
    text: [t("server.database-servers.sshtext"), t("server.database-servers.sshkey")],
    fields: [
      { name: "name", label: t("server.database-servers.profile"), required: true, hint: t("server.database-servers.profilehint") },
      { name: "host", label: t("server.database-servers.host"), kind: "code", required: true },
      { name: "port", label: t("server.database-servers.sshport"), kind: "number", required: true, value: 22 },
      { name: "user", label: t("server.database-servers.sshuser"), kind: "code", required: true, value: "root" },
      { name: "password", label: t("kit.password"), kind: "password", autocomplete: "new-password" },
      { name: "sshkey_name", label: t("server.database-servers.keyname"), kind: "code", hint: t("server.database-servers.keyhint") },
      { name: "sshkey_passphrase", label: t("server.database-servers.passphrase"), kind: "password", autocomplete: "new-password" },
      {
        name: "root_escalation_method",
        label: t("server.database-servers.root"),
        kind: "select",
        options: [["", t("server.database-servers.isroot")], ["sudo", "sudo"], ["su", "su"]],
      },
      { name: "root_password", label: t("server.database-servers.rootpassword"), kind: "password", autocomplete: "new-password", hint: t("server.database-servers.rootpasswordhint") },
    ],
    submit: t("server.database-servers.save"),
    run: async (v) => {
      const given = Object.fromEntries(Object.entries(v).filter(([, value]) => value !== ""));
      const { reason } = await whm("remote_mysql_create_profile_via_ssh", given);
      say(t("server.database-servers.made", { name: v.name, reason }), "warn");
      return everything.reload;
    },
  });
}

function remove({ name }) {
  ask({
    title: t("server.database-servers.removetitle", { name }),
    text: t("server.database-servers.removetext"),
    submit: t("server.database-servers.remove"),
    danger: true,
    run: async () => {
      await whm("remote_mysql_delete_profile", { name });
      say(t("server.database-servers.removed", { name }));
      return everything.reload;
    },
  });
}

show(everything);
