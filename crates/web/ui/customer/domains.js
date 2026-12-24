import { badge, button, code, el, limit, link, may, t } from "../kit/dom.js";
import { screenAt, uapi, uapiWithNotes } from "../kit/api.js";
import { ask, askTyped } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const views = { domains: memory(), redirects: memory() };
/** Rows of `domains_data`, with `kind`: main, addon, alias or sub. */
let domains, redirects, home;

const kinds = {
  main: t("customer.domains.main"),
  addon: t("customer.domains.addon"),
  alias: t("customer.domains.alias"),
  sub: t("customer.domains.sub"),
};
/** What the account needs to add or remove a domain of this kind. */
const feature = { addon: "addondomains", alias: "parkeddomains", sub: "subdomains" };
/** Of the encrypted address. */
const states = {
  always: t("customer.domains.always"),
  trusted: t("customer.domains.trusted"),
  selfsigned: t("customer.domains.selfsigned"),
};

const everything = area(async () => {
  let found, facts;
  [found, redirects, facts] = await Promise.all([
    uapi("DomainInfo/domains_data", { return_https_redirects_status: 1 }),
    uapi("Mime/list_redirects"),
    uapi("Variables/get_user_information", {
      name: ["home", "maximum_addon_domains", "maximum_subdomains", "maximum_parked_domains"],
    }),
  ]);
  home = facts.home;
  const lists = { main: found.main_domain, addon: found.addon_domains, alias: found.parked_domains, sub: found.sub_domains };
  // Each addon domain has a subdomain that carries its website. It goes with it, so it needs no row.
  const carriers = found.addon_domains.map((a) => a.servername);
  domains = Object.entries(lists).flatMap(([kind, list]) => list.map((d) => ({ ...d, kind })))
    .filter((d) => d.kind !== "sub" || !carriers.includes(d.domain));
  return [
    section(
      t("customer.domains.domains"),
      {
        about: t("customer.domains.used", {
          addons: limited(found.addon_domains, facts.maximum_addon_domains),
          subs: limited(found.sub_domains, facts.maximum_subdomains),
          aliases: limited(found.parked_domains, facts.maximum_parked_domains),
        }),
        actions: may("addondomains", "subdomains", "parkeddomains") && button(t("customer.domains.add"), add, { kind: "main" }),
      },
      table(
        {
          name: t("customer.domains.domains"),
          rows: domains,
          find: t("customer.domains.find"),
          columns: [
            { name: t("customer.domains.domain"), value: (d) => d.domain, show: nameOf, wide: true },
            { name: t("customer.domains.kind"), value: (d) => kinds[d.kind] },
            { name: t("customer.domains.folder"), value: folder, show: (d) => code(folder(d)) },
            { name: t("customer.domains.https"), value: (d) => states[secure(d)], show: (d) => badge(secure(d) === "selfsigned" ? "warn" : "good", states[secure(d)]) },
          ],
          actions: (d) => [
            may("redirects") && secure(d) === "trusted" && !redirectOf(d.domain) && button(t("customer.domains.onlyhttps"), () => onlyHttps(d.domain), { about: d.domain }),
            ["sub", "addon"].includes(d.kind) && may("subdomains", "addondomains") && button(t("customer.domains.move"), () => move(d), { about: d.domain }),
            (d.kind === "main" ? may("updatecontact", "team_manager", "user_manager") : d.kind !== "sub" && may(feature[d.kind])) && button(t("customer.domains.rename"), () => rename(d), { about: d.domain }),
            d.kind !== "main" && may(feature[d.kind]) && button(t("customer.domains.remove"), () => remove(d), { about: d.domain, kind: "danger" }),
          ].filter(Boolean),
        },
        views.domains,
      ),
    ),
    section(
      t("customer.domains.redirects"),
      { about: t("customer.domains.redirectsabout"), actions: may("redirects") && button(t("customer.domains.addredirect"), addRedirect, { kind: "main" }) },
      table(
        {
          name: t("customer.domains.redirects"),
          rows: redirects,
          empty: empty(t("customer.domains.noredirects")),
          find: t("customer.domains.findredirect"),
          columns: [
            { name: t("customer.domains.from"), value: (r) => r.domain + r.source, show: (r) => code(r.domain + r.source), wide: true },
            { name: t("customer.domains.to"), value: (r) => r.destination, show: (r) => code(r.destination), wide: true },
            { name: t("customer.domains.type"), value: (r) => t(r.type === "permanent" ? "customer.domains.permanent" : "customer.domains.temporary") },
          ],
          actions: may("redirects") && ((r) => button(t("customer.domains.removeredirect"), () => removeRedirect(r), { about: r.domain + r.source, kind: "danger" })),
        },
        views.redirects,
      ),
    ),
    may("zoneedit") && el("p", {}, t("customer.domains.dns"), " ", link(t("customer.zones.name"), screenAt("zones"))),
  ];
});

const limited = (list, most) => t("customer.domains.of", { used: list.length, most: limit(most) });
const folder = (d) => (d.documentroot.startsWith(`${home}/`) ? d.documentroot.slice(home.length + 1) : d.documentroot);
const redirectOf = (domain) => redirects.find((r) => r.domain === domain && r.source === "/");
const secure = (d) => (d.is_https_redirecting ? "always" : d.can_https_redirect ? "trusted" : "selfsigned");

/** The name, and what else a visitor or the owner has to know about it. */
function nameOf(d) {
  const main = domains.find((x) => x.kind === "main");
  return [
    el("strong", {}, d.domain),
    d.kind === "addon" && el("p", { class: "hint" }, t("customer.domains.carrier", { name: d.servername })),
    d.kind === "alias" && el("p", { class: "hint" }, t("customer.domains.shows", { name: main.domain })),
  ].filter(Boolean);
}

/** Says what was done, with what the server wants its owner to know. */
async function change(call, params, text) {
  const { notes } = await uapiWithNotes(call, params);
  say([text, ...notes].join(" "));
  return everything.reload;
}

/** The domain of the account that a name is below, if there is one. The longest wins. */
const above = (name) => domains.filter((d) => d.kind !== "sub" && name.endsWith(`.${d.domain}`)).sort((a, b) => b.domain.length - a.domain.length)[0];

/** A free label for the subdomain that carries an addon domain. */
function carrier(name) {
  const taken = new Set(domains.flatMap((d) => [d.domain, d.servername]));
  const main = domains.find((d) => d.kind === "main").domain;
  const label = name.replaceAll(".", "-").slice(0, 55);
  let free = label;
  for (let n = 2; taken.has(`${free}.${main}`); n++) free = `${label}-${n}`;
  return free;
}

function add() {
  ask({
    title: t("customer.domains.add"),
    fields: [
      { name: "domain", label: t("customer.domains.newdomain"), kind: "code", required: true, most: 253, hint: t("customer.domains.newhint", { domain: domains[0].domain }) },
      { name: "site", label: t("customer.domains.shown"), kind: "select", options: [may("addondomains", "subdomains") && ["own", t("customer.domains.own")], may("parkeddomains") && ["same", t("customer.domains.same", { domain: domains[0].domain })]].filter(Boolean) },
      { name: "dir", label: t("customer.domains.folder"), kind: "code", hint: t("customer.domains.folderhint") },
    ],
    submit: t("customer.domains.add"),
    run: ({ domain, site, dir }) => {
      const name = domain.toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
      const text = t("customer.domains.added", { domain: name });
      if (site === "same") {
        if (dir) throw new Error(t("customer.domains.nofolder"));
        return change("Park/park", { domain: name }, text);
      }
      const parent = above(name)?.domain;
      if (parent) return change("SubDomain/addsubdomain", { domain: name.slice(0, -parent.length - 1), rootdomain: parent, dir }, text);
      return change("AddonDomain/addaddondomain", { newdomain: name, subdomain: carrier(name), dir }, text);
    },
  });
}

function move(d) {
  ask({
    title: t("customer.domains.movetitle", { domain: d.domain }),
    text: t("customer.domains.movetext"),
    fields: [{ name: "docroot", label: t("customer.domains.folder"), kind: "code", required: true, value: folder(d), hint: t("customer.domains.folderrule") }],
    submit: t("customer.domains.move"),
    run: ({ docroot }) => change("SubDomain/changedocroot", { domain: d.servername, docroot }, t("customer.domains.moved", { domain: d.domain, folder: docroot })),
  });
}

/** Mail, DNS records and the website follow. Those three rights are only for the owner, who alone may change the main domain. The account is closed to everybody for some seconds. */
function rename(d) {
  ask({
    title: t("customer.domains.renametitle", { domain: d.domain }),
    text: [t("customer.domains.renametext"), t("customer.domains.renamemail"), d.kind === "main" && t("customer.domains.renamemain")].filter(Boolean),
    fields: [{ name: "name", label: t("customer.domains.newname"), kind: "code", required: true, most: 253 }],
    submit: t("customer.domains.rename"),
    run: ({ name }) => change("Domain/rename_domain", { domain: d.domain, new_domain: name }, t("customer.domains.renamed", { domain: d.domain, name })),
  });
}

function remove(d) {
  const calls = {
    addon: ["AddonDomain/deladdondomain", { domain: d.domain, subdomain: d.servername }],
    alias: ["Park/unpark", { domain: d.domain }],
    sub: ["SubDomain/delsubdomain", { domain: d.domain }],
  };
  askTyped({
    word: d.domain,
    title: t("customer.domains.removetitle", { domain: d.domain }),
    text: [t(d.kind === "alias" ? "customer.domains.removealias" : "customer.domains.removetext"), t("customer.domains.removemail")],
    submit: t("customer.domains.remove"),
    run: () => change(...calls[d.kind], t("customer.domains.removed", { domain: d.domain })),
  });
}

/** Visitors with an http address go to the same page over https. */
function onlyHttps(domain) {
  ask({
    title: t("customer.domains.httpstitle", { domain }),
    text: t("customer.domains.httpstext"),
    submit: t("customer.domains.onlyhttps"),
    run: () => change("Mime/add_redirect", { domain, src: "/", redirect: `https://${domain}/`, redirect_wildcard: 1, type: "permanent" }, t("customer.domains.httpsset", { domain })),
  });
}

function addRedirect() {
  ask({
    title: t("customer.domains.addredirect"),
    fields: [
      { name: "domain", label: t("customer.domains.domain"), kind: "select", options: domains.map((d) => d.domain) },
      { name: "src", label: t("customer.domains.path"), kind: "code", required: true, value: "/", hint: t("customer.domains.pathhint") },
      { name: "redirect", label: t("customer.domains.target"), kind: "code", required: true, hint: t("customer.domains.targethint") },
      { name: "below", label: t("customer.domains.below"), kind: "checkbox", value: true, hint: t("customer.domains.belowhint") },
      { name: "type", label: t("customer.domains.type"), kind: "select", options: [["temp", t("customer.domains.temporary")], ["permanent", t("customer.domains.permanent")]], hint: t("customer.domains.typehint") },
    ],
    submit: t("customer.domains.addredirect"),
    run: ({ domain, src, redirect, below, type }) =>
      change("Mime/add_redirect", { domain, src, redirect, type, redirect_wildcard: below ? 1 : 0 }, t("customer.domains.redirected", { from: domain + src, to: redirect })),
  });
}

function removeRedirect({ domain, source }) {
  ask({
    title: t("customer.domains.removeredirecttitle", { from: domain + source }),
    text: t("customer.domains.removeredirecttext"),
    submit: t("customer.domains.removeredirect"),
    danger: true,
    run: () => change("Mime/delete_redirect", { domain, src: source }, t("customer.domains.redirectremoved", { from: domain + source })),
  });
}

show(everything);
