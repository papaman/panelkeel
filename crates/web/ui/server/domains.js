import { badge, button, code, el, link, may, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask, askTyped } from "../kit/dialog.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory({ inAddress: true });
const kinds = {
  main: t("customer.domains.main"),
  addon: t("customer.domains.addon"),
  parked: t("customer.domains.alias"),
  sub: t("customer.domains.sub"),
};
let domains;

/** A function of the customer's area, for the account that has the domain. */
async function as(user, name, params = {}) {
  const [module, func] = name.split("/");
  const { uapi } = (await whm("uapi_cpanel", { "cpanel.user": user, "cpanel.module": module, "cpanel.function": func, ...params })).data;
  if (uapi.status !== 1) throw new Error(uapi.errors?.[0] ?? t("kit.unknown"));
  return uapi.data;
}

const list = area(async () => {
  domains = (await whm("get_domain_info")).data.domains;
  const park = () => button(t("server.domains.park"), add, { kind: "main" });
  return table(
    {
      name: t("server.domains.name"),
      rows: domains,
      empty: empty(t("server.domains.none")),
      find: t("customer.domains.find"),
      create: park(),
      filter: {
        label: t("customer.domains.kind"),
        options: [["", t("server.domains.all")], ...Object.entries(kinds)],
        test: (d, kind) => d.domain_type === kind,
      },
      columns: [
        { name: t("customer.domains.domain"), value: (d) => d.domain, show: nameOf, wide: true },
        { name: t("customer.domains.kind"), value: (d) => kinds[d.domain_type], show: (d) => (d.domain_type === "main" ? kinds.main : badge("info", kinds[d.domain_type])) },
        { name: t("frame.user"), value: (d) => d.user, show: (d) => (may("acct-summary") ? link(d.user, screenAt("account", { user: d.user })) : d.user) },
        { name: t("customer.domains.folder"), value: (d) => d.docroot, show: (d) => code(d.docroot) },
      ],
      actions: (d) => [
        may("cpanel-api") && button(t("server.domains.forward"), () => forward(d), { about: d.domain }),
        d.domain_type !== "main" && may("edit-account") && button(t("customer.domains.remove"), () => remove(d), { about: d.domain, kind: "danger" }),
      ],
    },
    view,
  );
});

/** An alias has the folder of the website that it shows. */
function nameOf(d) {
  const shown = d.domain_type === "parked" && domains.find((x) => x.user === d.user && x.docroot === d.docroot && x.domain_type !== "parked");
  return [el("strong", {}, d.domain), shown && el("p", { class: "hint" }, t("customer.domains.shows", { name: shown.domain }))].filter(Boolean);
}

function add() {
  const sites = domains.filter((d) => d.domain_type !== "parked").map((d) => d.domain);
  if (!sites.length) return say(t("server.domains.none"), "bad");
  ask({
    title: t("server.domains.park"),
    text: t("server.domains.parktext"),
    fields: [
      { name: "domain", label: t("customer.domains.newdomain"), kind: "code", required: true, most: 253 },
      { name: "site", label: t("server.domains.site"), kind: "select", options: sites.sort(), hint: t("server.domains.sitehint") },
    ],
    submit: t("server.domains.park"),
    run: async ({ domain, site }) => {
      const { user } = domains.find((d) => d.domain === site);
      const { reason } = await whm("create_parked_domain_for_user", { username: user, domain, web_vhost_domain: site });
      say([t("customer.domains.added", { domain: domain.toLowerCase() }), reason !== "OK" && reason].filter(Boolean).join(" "));
      return list.reload;
    },
  });
}

function remove(d) {
  askTyped({
    word: d.domain,
    title: t("customer.domains.removetitle", { domain: d.domain }),
    text: [t(d.domain_type === "parked" ? "customer.domains.removealias" : "customer.domains.removetext"), t("customer.domains.removemail")],
    submit: t("customer.domains.remove"),
    run: async () => {
      await whm("delete_domain", { domain: d.domain });
      say(t("customer.domains.removed", { domain: d.domain }));
      return list.reload;
    },
  });
}

/** One redirect of the whole domain. The customer sees it in the list of redirects and can change it there. */
async function forward(d) {
  let now;
  try {
    now = (await as(d.user, "Mime/list_redirects")).find((r) => r.domain === d.domain && r.source === "/");
  } catch (error) {
    return say(error.message, "bad");
  }
  if (now) {
    return ask({
      title: t("server.domains.forwardtitle", { domain: d.domain }),
      text: [t("server.domains.leads", { domain: d.domain, target: now.destination }), t("customer.domains.removeredirecttext")],
      submit: t("server.domains.stop"),
      danger: true,
      run: async () => {
        await as(d.user, "Mime/delete_redirect", { domain: d.domain, src: "/" });
        say(t("customer.domains.redirectremoved", { from: d.domain }));
      },
    });
  }
  ask({
    title: t("server.domains.forwardtitle", { domain: d.domain }),
    text: t("server.domains.forwardtext"),
    fields: [
      { name: "redirect", label: t("customer.domains.target"), kind: "code", required: true, hint: t("customer.domains.targethint") },
      { name: "type", label: t("customer.domains.type"), kind: "select", options: [["temp", t("customer.domains.temporary")], ["permanent", t("customer.domains.permanent")]], hint: t("customer.domains.typehint") },
    ],
    submit: t("server.domains.forward"),
    run: async (v) => {
      await as(d.user, "Mime/add_redirect", { domain: d.domain, src: "/", redirect_wildcard: 1, ...v });
      say(t("customer.domains.redirected", { from: d.domain, to: v.redirect }));
    },
  });
}

show(list);
