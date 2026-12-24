import { badge, button, code, el, number, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { area, empty, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { attempt, changePackages, lastWork } from "../shared/software.js";
import { picker } from "../shared/websites.js";

const versionsView = memory({ down: true });
const extensionsView = memory();
let chosen;

const everything = area(async () => {
  const { versions } = (await whm("panelkeel_php")).data;
  const installed = versions.filter((v) => v.installed);
  chosen = installed.find((v) => v.version === chosen)?.version ?? installed.find((v) => v.default)?.version;
  return [
    section(t("server.php-versions.versions"), { about: t("server.php-versions.versionsabout") }, versionList(versions)),
    installed.length > 0 && section(t("server.php-versions.extensions"), { about: t("server.php-versions.extensionsabout") }, extensions(installed)),
    await lastWork(everything.reload),
  ];
});

const versionList = (versions) =>
  table(
    {
      name: t("server.php-versions.versions"),
      rows: versions,
      empty: empty(t("server.php-versions.none")),
      columns: [
        { name: t("server.php-versions.version"), value: (v) => v.version, show: (v) => [`PHP ${v.version} `, v.default === 1 && badge("info", t("server.php-versions.default"))].filter(Boolean) },
        {
          name: t("server.php-versions.state"),
          value: (v) => v.installed * 2 + v.outdated,
          show: (v) => [
            v.installed ? badge("good", t("server.php-versions.installed")) : t("server.php-versions.notinstalled"),
            v.outdated === 1 && [" ", badge("warn", t("server.php-versions.outdated"))],
          ].flat().filter(Boolean),
          wide: true,
        },
        { name: t("server.php-versions.websites"), value: (v) => v.websites, show: (v) => number(v.websites), number: true },
      ],
      actions: (v) => [
        !v.installed && button(t("server.php-versions.install"), attempt(() => install(v)), { about: `PHP ${v.version}` }),
        v.installed === 1 && !v.fixed && !v.default && v.websites === 0 && button(t("server.php-versions.remove"), attempt(() => remove(v)), { about: `PHP ${v.version}` }),
        v.websites > 0 && el("a", { class: "button", href: screenAt("php") }, t("server.php-versions.choose")),
      ].filter(Boolean),
    },
    versionsView,
  );

const install = (v) =>
  changePackages({
    title: t("server.php-versions.installtitle", { version: v.version }),
    text: [t("server.php-versions.installtext"), v.outdated === 1 && t("server.php-versions.outdatedtext")],
    submit: t("server.php-versions.install"),
    changed: everything.reload,
    install: [v.package],
  });

const remove = (v) =>
  changePackages({
    title: t("server.php-versions.removetitle", { version: v.version }),
    text: t("server.php-versions.removetext"),
    submit: t("server.php-versions.remove"),
    danger: true,
    changed: everything.reload,
    uninstall: [v.package],
  });

function extensions(installed) {
  const place = el("div");
  const draw = () => {
    chosen = which.value();
    const version = installed.find((v) => v.version === chosen);
    place.replaceChildren(
      table(
        {
          name: t("server.php-versions.extensions"),
          rows: version.extensions,
          empty: empty(t("server.php-versions.noextensions")),
          find: t("server.php-versions.find"),
          columns: [
            { name: t("server.php-versions.extension"), value: (e) => e.name, show: (e) => code(e.name) },
            { name: t("server.php-versions.description"), value: (e) => e.about, wide: true },
            { name: t("server.php-versions.state"), value: (e) => e.installed, show: (e) => (e.installed ? badge("good", t("server.php-versions.installed")) : t("server.php-versions.notinstalled")) },
          ],
          actions: (e) => {
            if (e.fixed) return el("p", { class: "hint" }, t("server.php-versions.needed"));
            const about = { name: e.name, version: chosen };
            const [title, submit, change] = e.installed
              ? [t("server.php-versions.removeextension", about), t("server.php-versions.remove"), { danger: true, uninstall: [e.package] }]
              : [t("server.php-versions.installextension", about), t("server.php-versions.install"), { install: [e.package] }];
            const run = () => changePackages({ title, text: t("server.php-versions.extensiontext"), submit, changed: everything.reload, ...change });
            return button(submit, attempt(run), { about: e.name });
          },
        },
        extensionsView,
      ),
    );
  };
  const options = installed.toReversed().map((v) => [v.version, `PHP ${v.version}`]);
  const which = picker({ name: "version", label: t("server.php-versions.version"), options, changed: draw });
  which.box.querySelector("select").value = chosen;
  draw();
  return [which.box, place];
}

show(everything);
