import { button, code, el, link, may, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi, uapiWithNotes } from "../kit/api.js";
import { ask, askTyped, show as showDialog } from "../kit/dialog.js";
import { copyButton } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
let domains;

const everything = area(async () => {
  const [names, found] = await Promise.all([uapi("DynamicDNS/list"), uapi("DomainInfo/list_domains")]);
  // A subdomain belongs to a website, so its zone is the one above it.
  domains = [found.main_domain, ...found.addon_domains, ...found.parked_domains];
  return [
    section(
      t("customer.dynamic-dns.names"),
      { about: t("customer.dynamic-dns.namesabout"), actions: button(t("customer.dynamic-dns.create"), create, { kind: "main" }) },
      table(
        {
          name: t("customer.dynamic-dns.names"),
          rows: names,
          empty: empty(t("customer.dynamic-dns.none")),
          find: t("customer.dynamic-dns.find"),
          columns: [
            { name: t("customer.dynamic-dns.domain"), value: (n) => `${n.domain} ${n.description}`, show: (n) => [code(n.domain), n.description && el("p", { class: "hint" }, n.description)], wide: true },
            { name: t("customer.dynamic-dns.updated"), value: (n) => n.last_update_time ?? 0, show: (n) => (n.last_update_time ? timeOf(n.last_update_time) : t("customer.dynamic-dns.never")) },
            { name: t("customer.dynamic-dns.called"), value: (n) => n.last_run_times[0] ?? 0, show: (n) => (n.last_run_times.length ? timeOf(n.last_run_times[0]) : t("customer.dynamic-dns.never")) },
          ],
          actions: (n) => [
            button(t("customer.dynamic-dns.address"), () => address(n.domain, n.id), { about: n.domain }),
            button(t("customer.dynamic-dns.describe"), () => describe(n), { about: n.domain }),
            button(t("customer.dynamic-dns.renew"), () => renew(n), { about: n.domain }),
            button(t("customer.dynamic-dns.delete"), () => remove(n), { about: n.domain, kind: "danger" }),
          ],
        },
        view,
      ),
    ),
    may("zoneedit") && el("p", {}, t("customer.dynamic-dns.records"), " ", link(t("customer.zones.name"), screenAt("zones"))),
  ];
});

/** What a device has to call. */
function address(domain, id) {
  const text = `${location.origin}/cpanelwebcall/${id}`;
  showDialog({
    title: t("customer.dynamic-dns.addresstitle", { domain }),
    content: [
      el("p", {}, t("customer.dynamic-dns.addresstext")),
      el("pre", { tabindex: "0" }, text),
      el("div", { class: "row" }, copyButton(() => text, domain)),
      el("p", {}, t("customer.dynamic-dns.example")),
      el("pre", { tabindex: "0" }, `*/5 * * * * curl -s ${text}`),
      el("p", { class: "hint" }, t("customer.dynamic-dns.secret")),
    ],
  });
}

function create() {
  ask({
    title: t("customer.dynamic-dns.create"),
    fields: [
      { name: "label", label: t("customer.dynamic-dns.label"), kind: "code", required: true, most: 190, hint: t("customer.dynamic-dns.labelhint") },
      { name: "domain", label: t("customer.dynamic-dns.below"), kind: "select", options: domains },
      { name: "description", label: t("customer.dynamic-dns.description"), most: 200, hint: t("customer.dynamic-dns.descriptionhint") },
    ],
    submit: t("customer.dynamic-dns.create"),
    run: async ({ label, domain, description }) => {
      const name = `${label}.${domain}`.toLowerCase();
      const { data, notes } = await uapiWithNotes("DynamicDNS/create", { domain: name, description });
      say([t("customer.dynamic-dns.created", { domain: name }), ...notes].join(" "));
      return async () => {
        await everything.reload();
        address(name, data.id);
      };
    },
  });
}

function describe({ domain, description, id }) {
  ask({
    title: t("customer.dynamic-dns.describetitle", { domain }),
    fields: [{ name: "description", label: t("customer.dynamic-dns.description"), most: 200, required: true, value: description }],
    submit: t("customer.dynamic-dns.describe"),
    run: async (v) => {
      await uapi("DynamicDNS/set_description", { id, ...v });
      say(t("customer.dynamic-dns.described", { domain }));
      return everything.reload;
    },
  });
}

function renew({ domain, id }) {
  ask({
    title: t("customer.dynamic-dns.renewtitle", { domain }),
    text: t("customer.dynamic-dns.renewtext"),
    submit: t("customer.dynamic-dns.renew"),
    danger: true,
    run: async () => {
      const made = await uapi("DynamicDNS/recreate", { id });
      say(t("customer.dynamic-dns.renewed", { domain }));
      return async () => {
        await everything.reload();
        address(domain, made.id);
      };
    },
  });
}

function remove({ domain, id }) {
  askTyped({
    word: domain,
    title: t("customer.dynamic-dns.deletetitle", { domain }),
    text: t("customer.dynamic-dns.deletetext"),
    submit: t("customer.dynamic-dns.delete"),
    run: async () => {
      await uapi("DynamicDNS/delete", { id });
      say(t("customer.dynamic-dns.deleted", { domain }));
      return everything.reload;
    },
  });
}

show(everything);
