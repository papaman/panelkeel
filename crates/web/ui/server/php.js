import { button, el, number, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { form } from "../kit/form.js";
import { memory, table } from "../kit/table.js";
import { settings } from "../shared/php-settings.js";
import { follows, phpName, picker, versionOptions } from "../shared/websites.js";

const view = memory({ inAddress: true });
/** The names of the API and their texts. */
const LIMITS = [
  ["pm_max_children", t("server.php.children"), t("server.php.childrenhint")],
  ["pm_max_requests", t("server.php.requests"), t("server.php.requestshint")],
  ["pm_process_idle_timeout", t("server.php.idle"), t("server.php.idlehint")],
];
const limitFields = (values) => LIMITS.map(([name, label, hint]) => ({ name, label, hint, kind: "number", min: 1, required: true, value: values[name] }));

const everything = area(async () => {
  const [found, installed, standard, pool] = await Promise.all([
    whm("php_get_vhost_versions"),
    whm("php_get_installed_versions"),
    whm("php_get_system_default_version"),
    whm("php_fpm_config_get"),
  ]);
  const names = installed.data.versions;
  const now = standard.data.version;
  const options = versionOptions(names, now);
  const limits = Object.fromEntries(pool.data.config.filter((c) => LIMITS.some(([n]) => n === c.base_flag_name)).map((c) => [c.base_flag_name, c.value]));
  return [
    section(
      t("server.php.server"),
      { about: t("server.php.serverabout") },
      form({
        fields: [{ name: "version", label: t("server.php.default"), kind: "select", options: names.toReversed().map((v) => [v, phpName(v)]), value: now }],
        submit: t("server.php.setdefault"),
        run: async ({ version }) => {
          await whm("php_set_system_default_version", { version });
          say(t("server.php.defaultset", { version: phpName(version) }));
          await everything.reload();
        },
      }),
    ),
    section(
      t("server.php.websites"),
      { about: t("server.php.websitesabout"), actions: button(t("server.php.standardlimits"), () => standardLimits(limits)) },
      table(
        {
          name: t("server.php.websites"),
          rows: found.data.versions,
          empty: empty(t("server.php.none")),
          find: t("websites.find"),
          filter: {
            label: t("websites.version"),
            options: [["", t("server.php.every")], ...names.map((v) => [v, phpName(v)])],
            test: (w, version) => w.version === version,
          },
          columns: [
            { name: t("websites.website"), value: (w) => w.vhost, wide: true },
            { name: t("server.php.account"), value: (w) => w.account },
            { name: t("websites.version"), value: (w) => phpName(w.version), show: (w) => [phpName(w.version), follows(w) && el("p", { class: "hint" }, t("websites.standard"))].filter(Boolean) },
            { name: t("server.php.programs"), value: (w) => w.php_fpm_pool_parms.pm_max_children, show: (w) => number(w.php_fpm_pool_parms.pm_max_children), number: true },
          ],
          actions: (w) => button(t("websites.change"), () => change(w, options), { about: w.vhost }),
        },
        view,
      ),
    ),
    section(t("websites.settings"), { about: t("server.php.settingsabout") }, versionSettings(names)),
  ];
});

function change(w, options) {
  ask({
    title: t("websites.versiontitle", { website: w.vhost }),
    fields: [
      { name: "version", label: t("websites.version"), kind: "select", options, value: follows(w) ? "inherit" : w.version },
      ...limitFields(w.php_fpm_pool_parms),
    ],
    submit: t("websites.save"),
    run: async ({ version, ...limits }) => {
      // Only what is different, so that the website keeps following the server in the rest.
      const changed = Object.entries(limits).filter(([name, value]) => Number(value) !== Number(w.php_fpm_pool_parms[name]));
      const php_fpm_pool_parms = changed.length ? JSON.stringify(Object.fromEntries(changed.map(([n, v]) => [n, Number(v)]))) : "";
      await whm("php_set_vhost_versions", { vhost: [w.vhost], version, php_fpm_pool_parms });
      say(t("websites.versionset", { website: w.vhost }));
      return everything.reload;
    },
  });
}

function standardLimits(limits) {
  ask({
    title: t("server.php.standardlimits"),
    text: t("server.php.standardtext"),
    fields: limitFields(limits),
    submit: t("websites.save"),
    run: async (values) => {
      const config = Object.entries(values).map(([name, value]) => ({ base_flag_name: name, trinary_admin_value: 0, value }));
      await whm("php_fpm_config_set", { config: JSON.stringify(config), validate_only: 0 });
      say(t("server.php.standardset"));
      return everything.reload;
    },
  });
}

function versionSettings(names) {
  const which = picker({ name: "version", label: t("websites.version"), options: names.toReversed().map((v) => [v, phpName(v)]), changed: () => list.reload() });
  const version = () => ({ version: which.value() });
  const list = settings({
    all: true,
    list: async () => (await whm("php_ini_get_directives", version())).data,
    text: async () => (await whm("php_ini_get_content", version())).data,
    set: (directive) => whm("php_ini_set_directives", { ...version(), directive: [directive] }),
    write: (content) => whm("php_ini_set_content", { ...version(), content }),
    place: () => phpName(which.value()),
  });
  return el("div", {}, which.box, list);
}

show(everything);
