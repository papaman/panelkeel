// The version of this machine's database server, and newer ones.
import { badge, button, el, facts, note, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask, askTyped } from "../kit/dialog.js";
import { area, say, section, show } from "../kit/screen.js";

const STATES = {
  "in progress": ["info", t("server.database-version.running")],
  success: ["good", t("server.database-version.success")],
  failed: ["bad", t("server.database-version.failed")],
};
let timer;

const everything = area(async () => {
  clearTimeout(timer);
  const { versions, upgrade_id: id } = (await whm("panelkeel_database_upgrades")).data;
  const last = id && (await whm("background_mysql_upgrade_status", { upgrade_id: id })).data;
  const busy = last && last.state === "in progress";
  if (busy) timer = setTimeout(() => everything.reload(), 3000);
  return [
    section(
      t("server.database-version.version"),
      {
        about: t("server.database-version.versionabout"),
        actions: !busy && [
          button(t("server.database-version.check"), check),
          button(versions.length > 1 ? t("server.database-version.upgrade") : t("server.database-version.reinstall"), () => upgrade(versions), { kind: "main" }),
        ],
      },
      facts([
        [t("server.database-version.installed"), `MariaDB ${versions[0]}`],
        [t("server.database-version.newer"), versions.slice(1).join(", ") || t("server.database-version.newest")],
      ]),
    ),
    last && progress(id, last),
  ];
});

function progress(id, { state, log, error_log: errors }) {
  const title = t("server.database-version.last");
  const text = el("pre", { tabindex: "0", role: "region", "aria-label": t("server.database-version.log") }, log || t("server.database-version.nolog"));
  return section(
    title,
    { about: id },
    el("p", {}, badge(...STATES[state])),
    errors && note(state === "failed" ? "bad" : "warn", errors),
    text,
  );
}

function check() {
  ask({
    title: t("server.database-version.check"),
    text: t("server.database-version.checktext"),
    submit: t("server.database-version.check"),
    run: async () => {
      await whm("background_mysql_upgrade_checker_run");
      return everything.reload;
    },
  });
}

function upgrade([installed, ...newer]) {
  ask({
    title: t("server.database-version.upgrade"),
    text: [t("server.database-version.upgradetext"), t("server.database-version.upgradeback"), t("server.database-version.upgradenoway")],
    fields: [
      {
        name: "version",
        label: t("server.database-version.to"),
        kind: "select",
        options: [...newer.map((v) => [v, `MariaDB ${v}`]), [installed, t("server.database-version.again", { version: installed })]],
      },
    ],
    submit: t("server.database-version.continue"),
    run: async ({ version }) => () =>
      askTyped({
        title: t("server.database-version.sure", { version }),
        text: t("server.database-version.suretext"),
        word: version,
        submit: t("server.database-version.start"),
        run: async () => {
          await whm("start_background_mysql_upgrade", { version });
          say(t("server.database-version.started"));
          return everything.reload;
        },
      }),
  });
}

show(everything);
