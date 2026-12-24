import { badge, button, may, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { settings } from "../shared/php-settings.js";
import { follows, phpName, picker, versionOptions } from "../shared/websites.js";

const view = memory();

const versions = area(async () => {
  const [websites, installed, standard] = await Promise.all([
    uapi("LangPHP/php_get_vhost_versions"),
    uapi("LangPHP/php_get_installed_versions"),
    uapi("LangPHP/php_get_system_default_version"),
  ]);
  const options = versionOptions(installed.versions, standard.version);
  return table(
    {
      name: t("customer.php.versions"),
      rows: websites,
      find: t("websites.find"),
      columns: [
        { name: t("websites.website"), value: (w) => w.vhost, wide: true },
        { name: t("websites.version"), value: (w) => phpName(w.version) },
        { name: t("websites.chosen"), value: (w) => t(follows(w) ? "websites.server" : "websites.own"), show: (w) => badge("info", t(follows(w) ? "websites.server" : "websites.own")) },
      ],
      actions: (w) => button(t("websites.changeversion"), () => choose(w, options), { about: w.vhost }),
    },
    view,
  );
});

function choose(w, options) {
  ask({
    title: t("websites.versiontitle", { website: w.vhost }),
    text: t("customer.php.versiontext"),
    fields: [{ name: "version", label: t("websites.version"), kind: "select", options, value: follows(w) ? "inherit" : w.version }],
    submit: t("websites.changeversion"),
    run: async ({ version }) => {
      await uapi("LangPHP/php_set_vhost_versions", { vhost: [w.vhost], version });
      say(t("websites.versionset", { website: w.vhost }));
      return versions.reload;
    },
  });
}

const own = area(async () => {
  const websites = (await uapi("LangPHP/php_get_vhost_versions")).map((w) => w.vhost);
  const where = picker({
    name: "website",
    label: t("customer.php.where"),
    options: [["", t("customer.php.all")], ...websites],
    changed: () => list.reload(),
  });
  const scope = () => (where.value() ? { type: "vhost", vhost: where.value() } : { type: "home" });
  const list = settings({
    list: () => uapi("LangPHP/php_ini_get_user_basic_directives", scope()),
    text: () => uapi("LangPHP/php_ini_get_user_content", scope()),
    set: (directive) => uapi("LangPHP/php_ini_set_user_basic_directives", { ...scope(), directive: [directive] }),
    write: (content) => uapi("LangPHP/php_ini_set_user_content", { ...scope(), content }),
    place: () => where.value() || t("customer.php.all"),
  });
  return [where.box, list];
});

show(
  may("multiphp") && section(t("customer.php.versions"), { about: t("customer.php.versionsabout") }, versions),
  may("multiphp_ini_editor") && section(t("websites.settings"), { about: t("customer.php.settingsabout") }, own),
);
