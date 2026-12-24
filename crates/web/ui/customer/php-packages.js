import { button, code, el, link, note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { copyButton, form } from "../kit/form.js";
import { jobs } from "../kit/jobs.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const language = "php";
const MOST = 200;
const views = { found: memory(), installed: memory() };
const docs = (name) => `https://pear.php.net/package/${name}`;
let looked = "";

const found = area(async () => {
  if (!looked) return [];
  const all = await uapi("PanelKeelApps/find_libraries", { language, text: looked });
  return [
    all.length >= MOST && note("info", t("customer.php-packages.many", { n: MOST })),
    table({
      name: t("customer.php-packages.found"),
      rows: all.map((l, order) => ({ ...l, order })),
      empty: empty(t("customer.php-packages.nothing")),
      columns: [
        { name: t("customer.php-packages.module"), value: (l) => l.name, sort: (l) => l.order, show: (l) => code(l.name), wide: true },
        { name: t("customer.php-packages.version"), value: (l) => l.version },
        { name: t("customer.php-packages.aboutit"), value: (l) => l.about, wide: true },
      ],
      actions: (l) => [button(t("customer.php-packages.get"), () => install(l.name), { about: l.name }), link(t("customer.php-packages.docs"), docs(l.name), l.name)],
    }, views.found),
  ];
});

const installed = area(async () => {
  const [all, { home }] = await Promise.all([
    uapi("PanelKeelApps/list_libraries", { language }),
    uapi("Variables/get_user_information", { name: "home" }),
  ]);
  const line = `set_include_path('${home}/pear/php' . PATH_SEPARATOR . get_include_path());`;
  return [
    section(
      t("customer.php-packages.installed"),
      {},
      table({
        name: t("customer.php-packages.installed"),
        rows: all,
        empty: empty(t("customer.php-packages.none")),
        columns: [
          { name: t("customer.php-packages.module"), value: (l) => l.name, show: (l) => code(l.name), wide: true },
          { name: t("customer.php-packages.version"), value: (l) => l.version },
        ],
        actions: (l) => [
          button(t("customer.php-packages.update"), () => install(l.name), { about: l.name }),
          button(t("customer.php-packages.remove"), () => remove(l.name), { about: l.name, kind: "danger" }),
          link(t("customer.php-packages.docs"), docs(l.name), l.name),
        ],
      }, views.installed),
    ),
    section(
      t("customer.php-packages.use"),
      { about: t("customer.php-packages.useabout") },
      el("div", { class: "row" }, code(line), copyButton(() => line, t("customer.php-packages.copy"))),
    ),
  ];
});

const work = jobs(["install_library", "remove_library"], () => installed.reload());

async function install(name) {
  try {
    await uapi("PanelKeelApps/install_library", { language, name });
    say(t("customer.php-packages.started"), "info");
    await work.reload();
  } catch (error) {
    say(error.message, "bad");
  }
}

function remove(name) {
  ask({
    title: t("customer.php-packages.removetitle", { name }),
    text: t("customer.php-packages.removetext"),
    submit: t("customer.php-packages.remove"),
    danger: true,
    run: async () => {
      await uapi("PanelKeelApps/remove_library", { language, name });
      say(t("customer.php-packages.started"), "info");
      return work.reload;
    },
  });
}

show(
  section(
    t("customer.php-packages.install"),
    { about: t("customer.php-packages.installabout") },
    form({
      fields: [{ name: "text", label: t("customer.php-packages.search"), kind: "code", required: true, least: 2, most: 100, hint: t("customer.php-packages.modulehint") }],
      submit: t("customer.php-packages.find"),
      run: async ({ text }) => {
        looked = text;
        await found.reload();
      },
    }),
    found,
  ),
  installed,
  work,
);
