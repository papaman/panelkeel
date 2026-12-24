import { button, code, el, link, note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { copyButton, form } from "../kit/form.js";
import { jobs } from "../kit/jobs.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const language = "perl";
const MOST = 200;
const views = { found: memory(), installed: memory() };
const docs = (name) => `https://metacpan.org/pod/${name}`;
let looked = "";

const found = area(async () => {
  if (!looked) return [];
  const all = await uapi("PanelKeelApps/find_libraries", { language, text: looked });
  return [
    all.length >= MOST && note("info", t("customer.perl-modules.many", { n: MOST })),
    table({
      name: t("customer.perl-modules.found"),
      rows: all.map((l, order) => ({ ...l, order })),
      empty: empty(t("customer.perl-modules.nothing")),
      columns: [
        { name: t("customer.perl-modules.module"), value: (l) => l.name, sort: (l) => l.order, show: (l) => code(l.name), wide: true },
        { name: t("customer.perl-modules.version"), value: (l) => l.version },
      ],
      actions: (l) => [button(t("customer.perl-modules.get"), () => install(l.name), { about: l.name }), link(t("customer.perl-modules.docs"), docs(l.name), l.name)],
    }, views.found),
  ];
});

const installed = area(async () => {
  const [all, { home }] = await Promise.all([
    uapi("PanelKeelApps/list_libraries", { language }),
    uapi("Variables/get_user_information", { name: "home" }),
  ]);
  const line = `use lib '${home}/perl5/lib/perl5';`;
  return [
    section(
      t("customer.perl-modules.installed"),
      {},
      table({
        name: t("customer.perl-modules.installed"),
        rows: all,
        empty: empty(t("customer.perl-modules.none")),
        columns: [
          { name: t("customer.perl-modules.module"), value: (l) => l.name, show: (l) => code(l.name), wide: true },
          { name: t("customer.perl-modules.version"), value: (l) => l.version },
        ],
        actions: (l) => [
          button(t("customer.perl-modules.update"), () => install(l.name), { about: l.name }),
          button(t("customer.perl-modules.remove"), () => remove(l.name), { about: l.name, kind: "danger" }),
          link(t("customer.perl-modules.docs"), docs(l.name), l.name),
        ],
      }, views.installed),
    ),
    section(
      t("customer.perl-modules.use"),
      { about: t("customer.perl-modules.useabout") },
      el("div", { class: "row" }, code(line), copyButton(() => line, t("customer.perl-modules.copy"))),
    ),
  ];
});

const work = jobs(["install_library", "remove_library"], () => installed.reload());

async function install(name) {
  try {
    await uapi("PanelKeelApps/install_library", { language, name });
    say(t("customer.perl-modules.started"), "info");
    await work.reload();
  } catch (error) {
    say(error.message, "bad");
  }
}

function remove(name) {
  ask({
    title: t("customer.perl-modules.removetitle", { name }),
    text: t("customer.perl-modules.removetext"),
    submit: t("customer.perl-modules.remove"),
    danger: true,
    run: async () => {
      await uapi("PanelKeelApps/remove_library", { language, name });
      say(t("customer.perl-modules.started"), "info");
      return work.reload;
    },
  });
}

show(
  section(
    t("customer.perl-modules.install"),
    { about: t("customer.perl-modules.installabout") },
    form({
      fields: [{ name: "text", label: t("customer.perl-modules.search"), kind: "code", required: true, least: 2, most: 100, hint: t("customer.perl-modules.modulehint") }],
      submit: t("customer.perl-modules.find"),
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
