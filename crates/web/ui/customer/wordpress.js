import { badge, button, code, el, facts, link, note, t } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask, askTyped, show as showDialog } from "../kit/dialog.js";
import { jobs } from "../kit/jobs.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
let sites, domains;

const everything = area(async () => {
  let names;
  [sites, names] = await Promise.all([uapi("PanelKeelWordPress/list_sites"), uapi("DomainInfo/list_domains")]);
  domains = [names.main_domain, ...names.addon_domains, ...names.sub_domains];
  return section(
    t("customer.wordpress.sites"),
    {
      about: t("customer.wordpress.sitesabout"),
      actions: [
        button(t("customer.wordpress.search"), search),
        button(t("customer.wordpress.install"), install, { kind: "main" }),
      ],
    },
    table(
      {
        name: t("customer.wordpress.sites"),
        rows: sites,
        empty: empty(t("customer.wordpress.none")),
        find: t("customer.wordpress.find"),
        columns: [
          { name: t("customer.wordpress.site"), value: (s) => s.address, show: nameOf, wide: true },
          { name: t("customer.wordpress.version"), value: (s) => s.version, show: (s) => s.version || badge("info", t("customer.wordpress.installing")) },
          { name: t("customer.wordpress.database"), value: (s) => s.database ?? "", show: (s) => (s.database ? code(s.database) : t("customer.wordpress.unknown")) },
        ],
        actions: (s) => (s.installing ? [] : [
          button(t("customer.wordpress.signin"), () => signIn(s), { about: short(s) }),
          button(t("customer.wordpress.updates"), () => details(s), { about: short(s) }),
          link(t("customer.wordpress.backups"), screenAt("website-backups", { of: `wordpress:${s.id}` }), short(s)),
          button(t("customer.wordpress.copy"), () => copy(s), { about: short(s) }),
          button(t("customer.wordpress.remove"), () => remove(s), { about: short(s), kind: "danger" }),
        ]),
      },
      view,
    ),
  );
});

const work = jobs(["install_site", "update_site", "copy_site", "remove_site"], () => everything.reload());

/** The address without its beginning, which is how people call a site. */
const short = (s) => s.address.replace(/^https?:\/\//, "");

function nameOf(s) {
  const original = sites.find((x) => x.id === s.copy_of);
  return [
    s.address.startsWith("https:") ? link(short(s), s.address) : el("strong", {}, short(s)),
    original && el("p", { class: "hint" }, t("customer.wordpress.copyof", { site: short(original) })),
  ].filter(Boolean);
}

const reload = async () => {
  await everything.reload();
  await work.reload();
};

const place = (hint) => [
  { name: "domain", label: t("customer.wordpress.domain"), kind: "select", options: domains, required: true },
  { name: "folder", label: t("customer.wordpress.folder"), kind: "code", hint },
];

function install() {
  ask({
    title: t("customer.wordpress.install"),
    fields: [
      ...place(t("customer.wordpress.folderhint")),
      { name: "title", label: t("customer.wordpress.sitetitle"), required: true },
      { name: "user", label: t("customer.wordpress.admin"), required: true, most: 60, hint: t("customer.wordpress.adminhint") },
      { name: "password", label: t("kit.password"), kind: "newpassword", required: true, least: 8 },
      { name: "email", label: t("customer.wordpress.email"), kind: "email", required: true, hint: t("customer.wordpress.emailhint") },
      { name: "language", label: t("customer.wordpress.language"), kind: "code", hint: t("customer.wordpress.languagehint") },
    ],
    submit: t("customer.wordpress.installnow"),
    run: async (values) => {
      await uapi("PanelKeelWordPress/install_site", values);
      say(t("customer.wordpress.started"), "info");
      return reload;
    },
  });
}

async function search() {
  const before = sites.length;
  try {
    const found = await uapi("PanelKeelWordPress/find_sites");
    await everything.reload();
    say(t(found.length > before ? "customer.wordpress.found" : "customer.wordpress.nothingfound"), "info");
  } catch (error) {
    say(error.message, "bad");
  }
}

async function signIn(s) {
  // Opened during the click, because browsers block windows that come later.
  const tab = window.open("", "_blank");
  if (!tab) return say(t("customer.wordpress.blocked"), "bad");
  tab.opener = null;
  try {
    const { url } = await uapi("PanelKeelWordPress/create_sign_in_address", { id: s.id });
    tab.location.replace(url);
    say(t("customer.wordpress.opened", { site: short(s) }));
  } catch (error) {
    tab.close();
    say(error.message, "bad");
  }
}

function copy(s) {
  ask({
    title: t("customer.wordpress.copytitle", { site: short(s) }),
    text: t("customer.wordpress.copytext"),
    fields: place(t("customer.wordpress.copyhint")),
    submit: t("customer.wordpress.copy"),
    run: async (values) => {
      await uapi("PanelKeelWordPress/copy_site", { id: s.id, ...values });
      say(t("customer.wordpress.started"), "info");
      return reload;
    },
  });
}

function remove(s) {
  askTyped({
    word: short(s),
    title: t("customer.wordpress.removetitle", { site: short(s) }),
    text: t("customer.wordpress.removetext"),
    submit: t("customer.wordpress.remove"),
    run: async () => {
      await uapi("PanelKeelWordPress/remove_site", { id: s.id });
      say(t("customer.wordpress.started"), "info");
      return reload;
    },
  });
}

/** What is installed, asked from the site itself. */
function details(s) {
  let box;
  const update = (what) => async () => {
    try {
      await uapi("PanelKeelWordPress/update_site", { id: s.id, ...what });
      box.close();
      say(t("customer.wordpress.started"), "info");
      await reload();
    } catch (error) {
      say(error.message, "bad");
    }
  };
  const forget = async () => {
    try {
      await uapi("PanelKeelWordPress/remove_site", { id: s.id, keep: 1 });
      box.close();
      say(t("customer.wordpress.forgotten", { site: short(s) }));
      await reload();
    } catch (error) {
      say(error.message, "bad");
    }
  };
  const content = area(async () => {
    const d = await uapi("PanelKeelWordPress/get_site", { id: s.id });
    const parts = [
      ...d.plugins.map((p) => ({ ...p, kind: t("customer.wordpress.plugin") })),
      ...d.themes.map((p) => ({ ...p, kind: t("customer.wordpress.theme") })),
    ];
    const waiting = d.update || parts.some((p) => p.update);
    return [
      facts([
        [t("customer.wordpress.sitetitle"), d.title],
        [t("customer.wordpress.version"), d.version],
        [t("customer.wordpress.admins"), d.administrators.join(", ")],
        [t("customer.wordpress.searchengines"), t(d.hidden_from_search ? "customer.wordpress.hidden" : "customer.wordpress.visible")],
      ]),
      note(
        waiting || !d.update_checked ? "warn" : "good",
        el("p", {}, d.update ? t("customer.wordpress.newversion", { version: d.update }) : t(waiting ? "customer.wordpress.partswaiting" : d.update_checked ? "customer.wordpress.uptodate" : "customer.wordpress.unchecked")),
        waiting && el("div", { class: "row" },
          button(t("customer.wordpress.updateall"), update({ core: 1, plugins: 1, themes: 1 }), { kind: "main" }),
          d.update && button(t("customer.wordpress.updatecore"), update({ core: 1 }))),
      ),
      table({
        name: t("customer.wordpress.parts"),
        rows: parts,
        empty: empty(t("customer.wordpress.noparts")),
        columns: [
          { name: t("customer.wordpress.part"), value: (p) => p.name, show: (p) => [el("strong", {}, p.name), el("p", { class: "hint" }, p.kind)], wide: true },
          { name: t("customer.wordpress.inuse"), value: (p) => t(p.active ? "kit.yes" : "kit.no") },
          { name: t("customer.wordpress.version"), value: (p) => p.version },
          { name: t("customer.wordpress.available"), value: (p) => p.update ?? "", show: (p) => (p.update ? badge("warn", p.update) : "") },
        ],
      }),
      el("p", { class: "hint" }, t("customer.wordpress.forgettext")),
      el("div", { class: "row" }, button(t("customer.wordpress.forget"), forget)),
    ];
  });
  box = showDialog({ title: t("customer.wordpress.detailstitle", { site: short(s) }), content });
}

show(everything, work);
