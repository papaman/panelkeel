import { button, el, link, may, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask, askTyped } from "../kit/dialog.js";
import { area, empty, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { NSEC3, dnssec } from "../shared/dnssec.js";
import { zoneEditor } from "../shared/zone-editor.js";

const zone = query("zone").toLowerCase();
if (zone) {
  const server = {
    load: async () => (await whm("parse_dns_zone", { zone })).data.payload,
    save: (change) => whm("mass_edit_dns_zone", change),
  };
  const editor = zoneEditor(zone, server);
  const sign = async (name, params) => (await whm(name, { domain: zone, ...params })).data;
  const signing = {
    load: async () => (await sign("fetch_ds_records_for_domains")).domains[0].ds_records,
    start: () => sign("enable_dnssec_for_domains"),
    stop: () => sign("disable_dnssec_for_domains"),
    denial: (on) => (on ? sign("set_nsec3_for_domains", NSEC3) : sign("unset_nsec3_for_domains")),
    act: sign,
    // The zone has a new serial number, and the editor would take that for someone else's change.
    changed: () => editor.reload(),
  };
  const actions = [
    button(t("server.zones.reset"), () => reset(zone, editor.reload)),
    may("kill-dns") && button(t("server.zones.delete"), () => remove(zone, () => location.assign(screenAt("zones"))), { kind: "danger" }),
  ];
  show(el("p", { class: "back" }, link(t("server.zones.back"), screenAt("zones"))), section(zone, { actions }, editor), section(t("server.zones.dnssec"), {}, dnssec(zone, signing)));
} else {
  const view = memory({ inAddress: true });
  const adds = () => may("create-dns") && button(t("server.zones.create"), () => create(), { kind: "main" });
  const list = area(async () => [
    table(
      {
        name: t("server.zones.name"),
        rows: (await whm("listzones")).data.zone,
        empty: empty(t("server.zones.none"), adds()),
        find: t("server.zones.find"),
        create: adds(),
        columns: [{ name: t("server.zones.zone"), value: (z) => z.domain, show: (z) => link(z.domain, screenAt("zones", { zone: z.domain })) }],
        actions: (z) => [
          button(t("server.zones.reset"), () => reset(z.domain, list.reload), { about: z.domain }),
          may("kill-dns") && button(t("server.zones.delete"), () => remove(z.domain, list.reload), { about: z.domain, kind: "danger" }),
        ],
      },
      view,
    ),
  ]);
  show(list);
}

async function create() {
  // Only the administrator has a choice.
  const templates = may("all") ? (await whm("panelkeel_dns_templates")).data.templates.map((x) => x.name) : [];
  ask({
    title: t("server.zones.create"),
    fields: [
      { name: "domain", label: t("server.zones.zone"), kind: "code", required: true },
      { name: "ip", label: t("server.zones.ip"), kind: "code", required: true, hint: t("server.zones.iphint") },
      { name: "trueowner", label: t("server.zones.owner"), kind: "code", hint: t("server.zones.ownerhint") },
      ...(templates.length ? [{ name: "template", label: t("server.zones.template"), kind: "select", options: templates, value: "standard" }] : []),
    ],
    submit: t("server.zones.create"),
    run: async (v) => {
      say((await whm("adddns", v)).reason);
      return () => location.assign(screenAt("zones", { zone: v.domain.toLowerCase() }));
    },
  });
}

function reset(name, then) {
  ask({
    title: t("server.zones.resettitle", { zone: name }),
    text: t("server.zones.resettext"),
    submit: t("server.zones.reset"),
    danger: true,
    run: async () => {
      say((await whm("resetzone", { domain: name })).reason);
      return then;
    },
  });
}

function remove(name, then) {
  askTyped({
    word: name,
    title: t("server.zones.deletetitle", { zone: name }),
    text: t("server.zones.deletetext"),
    submit: t("server.zones.delete"),
    run: async () => {
      await whm("killdns", { domain: name });
      say(t("server.zones.deleted", { zone: name }));
      return then;
    },
  });
}
