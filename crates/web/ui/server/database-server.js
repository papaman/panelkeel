import { badge, bytes, button, code, el, facts, note, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
/** Sizes in bytes are also shown as people read them. */
const sized = (s) => (/_size$|_packet$|_limit$/.test(s.name) && Number(s.value) >= 1024 ? ` (${bytes(Number(s.value))})` : "");

const everything = area(async () => {
  const [version, servers] = await Promise.all([whm("current_mysql_version"), whm("panelkeel_database_servers")]);
  const about = facts([[t("server.database-server.version"), `MariaDB ${version.data.version}`]]);
  const active = servers.data.servers.find((s) => s.active);
  if (!active.local) return [about, note("info", t("server.database-server.elsewhere", { host: active.host })), root()];
  const [settings, advice] = await Promise.all([
    whm("panelkeel_database_settings"),
    whm("get_database_optimizations"),
  ]);
  return [
    about,
    section(
      t("server.database-server.advice"),
      { about: t("server.database-server.adviceabout") },
      table({
        name: t("server.database-server.advice"),
        rows: advice.data.payload,
        empty: empty(t("server.database-server.noadvice")),
        columns: [
          { name: t("server.database-server.setting"), value: (a) => a.name, show: (a) => code(a.name) },
          { name: t("server.database-server.better"), value: (a) => a.value, show: (a) => code(a.value) },
          { name: t("server.database-server.why"), value: (a) => a.reason, wide: true },
        ],
        actions: (a) => [button(t("server.database-server.use"), () => change({ name: a.name, value: a.value }), { about: a.name })],
      }),
    ),
    section(
      t("server.database-server.settings"),
      { about: t("server.database-server.settingsabout") },
      table(
        {
          name: t("server.database-server.settings"),
          rows: settings.data.settings,
          empty: empty(t("server.database-server.nosettings")),
          find: t("server.database-server.find"),
          columns: [
            { name: t("server.database-server.setting"), value: (s) => s.name, show: (s) => code(s.name) },
            { name: t("server.database-server.value"), value: (s) => s.value, show: (s) => [code(s.value || t("server.database-server.none")), sized(s)], wide: true },
            {
              name: t("server.database-server.source"),
              value: (s) => t(s.changed ? "server.database-server.changedhere" : "server.database-server.standard"),
              show: (s) => (s.changed ? badge("info", t("server.database-server.changedhere")) : t("server.database-server.standard")),
            },
          ],
          actions: (s) => [
            button(t("server.database-server.change"), () => change(s), { about: s.name }),
            s.changed ? button(t("server.database-server.reset"), () => reset(s.name), { about: s.name }) : null,
          ],
        },
        view,
      ),
    ),
    root(),
  ];
});

/** Always about this machine's own server. */
const root = () =>
  section(
    t("server.database-server.root"),
    { about: t("server.database-server.rootabout"), actions: button(t("server.database-server.setroot"), rootPassword) },
  );

const send = async (change) => (await whm("update_sql_config", { data: JSON.stringify([{ section: "mysqld", ...change }]) })).reason;
/** The server's words, unless it only says that all went well. */
const tell = (text, reason) => say(reason === "OK" ? text : `${text} ${reason}`, reason === "OK" ? "good" : "warn");

function change({ name, value }) {
  ask({
    title: t("server.database-server.changetitle", { name }),
    text: t("server.database-server.restart"),
    fields: [{ name: "value", label: t("server.database-server.value"), kind: "code", value, required: true, hint: t("server.database-server.valuehint") }],
    submit: t("server.database-server.save"),
    run: async (v) => {
      tell(t("server.database-server.saved", { name }), await send({ name, value: v.value }));
      return everything.reload;
    },
  });
}

function reset(name) {
  ask({
    title: t("server.database-server.resettitle", { name }),
    text: t("server.database-server.restart"),
    submit: t("server.database-server.reset"),
    run: async () => {
      tell(t("server.database-server.isreset", { name }), await send({ name, remove: true }));
      return everything.reload;
    },
  });
}

function rootPassword() {
  ask({
    title: t("server.database-server.setroot"),
    text: t("server.database-server.roottext"),
    fields: [{ name: "password", label: t("kit.newpassword"), kind: "newpassword", required: true, least: 12 }],
    submit: t("server.database-server.setroot"),
    run: async ({ password }) => {
      await whm("set_local_mysql_root_password", { password });
      say(t("server.database-server.rootset"));
    },
  });
}

show(everything);
