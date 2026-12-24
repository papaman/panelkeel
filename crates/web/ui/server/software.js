import { badge, button, code, el, many, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, empty, query, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { attempt, changePackages, lastWork } from "../shared/software.js";

const wanted = query("text");
const view = memory();
const STATES = {
  installed: ["good", t("server.software.installed")],
  updatable: ["warn", t("server.software.updatable")],
};

// Each search is an address of its own, so that the way back works.
const search = section(
  t("server.software.search"),
  { about: t("server.software.searchabout") },
  form({
    fields: [{ name: "text", label: t("server.software.text"), required: true, value: wanted }],
    submit: t("server.software.find"),
    run: async ({ text }) => location.assign(screenAt("software", { text })),
  }),
);

const ACTIONS = {
  install: (name) => ({ title: t("server.software.installtitle", { name }), text: t("server.software.installtext"), submit: t("server.software.install"), install: [name] }),
  update: (name) => ({ title: t("server.software.updatetitle", { name }), text: t("server.software.updatetext"), submit: t("server.software.update"), upgrade: [name] }),
  remove: (name) => ({ title: t("server.software.removetitle", { name }), text: t("server.software.removetext"), submit: t("server.software.remove"), uninstall: [name], danger: true }),
};

function offer(p, action) {
  const change = { ...ACTIONS[action](p.package), changed: () => found.reload() };
  return button(change.submit, attempt(() => changePackages(change)), { about: p.package });
}

const found = area(async () => {
  const last = await lastWork(() => found.reload());
  if (!wanted) return last;
  const { count, packages } = (await whm("panelkeel_search_packages", { text: wanted })).data;
  return [
    section(
      t("server.software.found"),
      { about: count > packages.length && many("server.software.more", count) },
      table(
        {
          name: t("server.software.found"),
          rows: packages.map((p, at) => ({ ...p, at })),
          empty: empty(t("server.software.none")),
          columns: [
            // The best ones first, as the server sorts them.
            { name: t("server.software.package"), value: (p) => `${p.package} ${p.about}`, sort: (p) => p.at, show: (p) => [code(p.package), el("p", { class: "hint" }, p.about)], wide: true },
            { name: t("server.software.version"), value: (p) => p.version_installed || p.version_latest, show: (p) => code(p.version_installed || p.version_latest) },
            { name: t("server.software.state"), value: (p) => p.state, show: (p) => (STATES[p.state] ? badge(...STATES[p.state]) : t("server.software.notinstalled")) },
          ],
          actions: (p) =>
            p.state === "not_installed"
              ? offer(p, "install")
              : [p.state === "updatable" && offer(p, "update"), offer(p, "remove")].filter(Boolean),
        },
        view,
      ),
    ),
    last,
  ];
});

show(search, found);
