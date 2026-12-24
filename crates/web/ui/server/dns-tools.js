import { badge, code, el, link, many, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";

const host = area(async () => {
  const [{ hostname }, main] = await Promise.all([whm("gethostname").then((a) => a.data), address()]);
  const row = (await whm("has_local_authority", { domain: hostname })).data.records[0];
  if (row.local_authority !== 1) {
    // The name of a server is usually below a domain that no account has.
    const parent = hostname.split(".").slice(1).join(".");
    if (!parent.includes(".")) return el("p", {}, t("server.dns-tools.shortname", { name: hostname }));
    return [
      el("p", {}, code(hostname), " ", badge("warn", t("server.dns-tools.elsewhere"))),
      el("p", {}, t("server.dns-tools.elsewheretext", { name: hostname, address: main, zone: parent })),
    ];
  }
  const zone = row.zone;
  const found = (await whm("dumpzone", { domain: zone })).data.zone.filter((r) => r.name === `${hostname}.` && ["A", "CNAME"].includes(r.type));
  const right = found.some((r) => r.type === "A" && r.address === main);
  const now = found.map((r) => `${r.type} ${r.address ?? r.cname}`).join(", ");
  if (found.length) {
    return [
      el("p", {}, code(hostname), " ", badge(right ? "good" : "warn", now)),
      el("p", {}, t(right ? "server.dns-tools.hostright" : "server.dns-tools.hostother", { address: main }), " ", link(zone, screenAt("zones", { zone }))),
    ];
  }
  return form({
    fields: [
      el("p", {}, code(hostname), " ", badge("bad", t("server.dns-tools.missing"))),
      { name: "address", label: t("server.dns-tools.address"), kind: "code", required: true, value: main, hint: t("server.dns-tools.addresshint", { zone }) },
    ],
    submit: t("server.dns-tools.addhost"),
    run: async (v) => {
      await whm("addzonerecord", { domain: zone, name: `${hostname}.`, type: "A", class: "IN", ttl: 14400, address: v.address });
      say(t("server.dns-tools.hostadded", { name: hostname }));
      await host.reload();
    },
  });
});

/** The one that the internet sees. A function, because the area above runs before this line. */
async function address() {
  return (await whm("listips")).data.ip.find((i) => i.mainaddr)?.public_ip ?? "";
}

const ttl = form({
  fields: [
    { name: "ttl", label: t("server.dns-tools.seconds"), kind: "number", required: true, min: 1, max: 2147483647, value: 14400, hint: t("server.dns-tools.secondshint") },
    { name: "zones", label: t("server.dns-tools.zones"), kind: "textarea", rows: 4, hint: t("server.dns-tools.zoneshint") },
    { name: "every", label: t("server.dns-tools.every"), kind: "checkbox", hint: t("server.dns-tools.everyhint") },
  ],
  submit: t("server.dns-tools.setttl"),
  run: async ({ ttl: seconds, zones, every }) => {
    const named = zones.split(/[\s,]+/).filter(Boolean);
    if (every === named.length > 0) throw new Error(t("server.dns-tools.which"));
    const all = every ? (await whm("listzones")).data.zone.map((z) => z.domain) : named;
    if (!all.length) throw new Error(t("server.dns-tools.nozones"));
    say((await whm("panelkeel_set_zone_ttl", { zone: all, ttl: seconds })).reason);
  },
});

const cleaned = el("div", { class: "area" });
const clean = form({
  fields: [],
  submit: t("server.dns-tools.clean"),
  kind: "",
  run: async () => {
    const { data, reason } = await whm("panelkeel_clean_dns");
    const { repaired, removed } = data;
    const list = (title, names) => names.length > 0 && [el("p", {}, title), el("ul", { class: "plain" }, names.map((n) => el("li", {}, code(n))))];
    cleaned.replaceChildren(...[list(t("server.dns-tools.repaired"), repaired), list(t("server.dns-tools.removed"), removed)].flat().filter(Boolean));
    say(reason === "OK" ? many("server.dns-tools.cleaned", repaired.length + removed.length) : reason);
  },
});

show(
  section(t("server.dns-tools.host"), { about: t("server.dns-tools.hostabout") }, host),
  section(t("server.dns-tools.ttl"), { about: t("server.dns-tools.ttlabout") }, ttl),
  section(t("server.dns-tools.cleanup"), { about: t("server.dns-tools.cleanupabout") }, clean, cleaned),
);
