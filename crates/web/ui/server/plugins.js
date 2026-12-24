import { button, code, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const linkView = memory();
const links = area(async () => {
  const { data } = await whm("panelkeel_list_plugins");
  // A group of the panel itself has only its ID here.
  const group = (l) => data.groups.find((g) => g.id === l.group && g.theme === l.theme)?.name ?? l.group;
  return table(
    {
      name: t("server.plugins.links"),
      rows: data.links,
      empty: empty(t("server.plugins.nolinks")),
      find: t("server.plugins.findlink"),
      columns: [
        { name: t("server.plugins.label"), value: (l) => l.name },
        { name: t("server.plugins.group"), value: group },
        { name: t("server.plugins.address"), value: (l) => l.uri, show: (l) => code(l.uri), wide: true },
        { name: t("server.plugins.theme"), value: (l) => l.theme },
      ],
      actions: (l) => [button(t("server.plugins.remove"), () => remove(l), { about: l.name, kind: "danger" })],
    },
    linkView,
  );
});

const applicationView = memory();
const applications = area(async () => {
  const { data } = await whm("get_appconfig_application_list");
  const rows = new Map();
  for (const service of ["cpanel", "whostmgr", "webmail"]) {
    for (const a of data[service]) rows.set(a.name, { ...a, services: [...(rows.get(a.name)?.services ?? []), service] });
  }
  const names = { cpanel: t("server.plugins.cpanel"), whostmgr: t("server.plugins.whostmgr"), webmail: t("server.plugins.webmail") };
  const user = (a) => {
    const name = a.user ?? (a.services.includes("whostmgr") ? "root" : "$authuser");
    return name === "$authuser" ? t("server.plugins.visitor") : name;
  };
  return table(
    {
      name: t("server.plugins.applications"),
      rows: [...rows.values()],
      empty: empty(t("server.plugins.noapplications")),
      find: t("server.plugins.findapplication"),
      columns: [
        { name: t("server.plugins.label"), value: (a) => a.name },
        { name: t("server.plugins.service"), value: (a) => a.services.map((s) => names[s]).join(", ") },
        { name: t("server.plugins.address"), value: (a) => a.url, show: (a) => code(a.url), wide: true },
        { name: t("server.plugins.runs"), value: user },
      ],
      actions: (a) => [button(t("server.plugins.unregister"), () => unregister(a.name), { about: a.name, kind: "danger" })],
    },
    applicationView,
  );
});

function remove({ id, theme, name }) {
  ask({
    title: t("server.plugins.removetitle", { name }),
    text: t("server.plugins.removetext"),
    submit: t("server.plugins.remove"),
    danger: true,
    run: async () => {
      await whm("panelkeel_remove_plugin", { id, theme, type: "link" });
      say(t("server.plugins.removed", { name }));
      return links.reload;
    },
  });
}

function unregister(name) {
  ask({
    title: t("server.plugins.unregistertitle", { name }),
    text: t("server.plugins.unregistertext"),
    submit: t("server.plugins.unregister"),
    danger: true,
    run: async () => {
      await whm("panelkeel_unregister_application", { name });
      say(t("server.plugins.unregistered", { name }));
      return applications.reload;
    },
  });
}

show(
  section(t("server.plugins.links"), { about: t("server.plugins.linksabout") }, links),
  section(t("server.plugins.applications"), { about: t("server.plugins.applicationsabout") }, applications),
);
