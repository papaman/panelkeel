import { badge, button, code, el, note, number, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask, reveal, show as window } from "../kit/dialog.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
let source = "panelkeel_dns_partners";

const everything = area(async () => {
  const { ready, partners } = (await whm(source)).data;
  source = "panelkeel_dns_partners";
  if (!ready) return note("bad", el("p", {}, t("server.dns-partners.notready")));
  const adds = () => [
    button(t("server.dns-partners.add"), () => add(false), { kind: "main" }),
    button(t("server.dns-partners.enter"), () => add(true)),
  ];
  return table(
    {
      name: t("server.dns-partners.name"),
      rows: partners,
      empty: empty(t("server.dns-partners.none"), el("div", { class: "row" }, adds())),
      create: el("div", { class: "row" }, adds(), button(t("server.dns-partners.check"), check)),
      columns: [
        { name: t("server.dns-partners.server"), value: (p) => p.name, show: (p) => [p.name, !(p.sends && p.receives) && [" ", badge("", direction(p))]] },
        { name: t("server.dns-partners.address"), value: (p) => p.address, show: (p) => code(p.port === 53 ? p.address : t("server.dns-partners.withport", p)) },
        {
          name: t("server.dns-partners.zones"),
          value: (p) => p.zones,
          show: (p) => [number(p.zones), p.refused > 0 && [" ", badge("warn", t("server.dns-partners.refused", { count: number(p.refused) }))]],
          number: true,
        },
        { name: t("server.dns-partners.news"), value: (p) => p.news, show: (p) => (p.news ? timeOf(p.news) : t("server.dns-partners.never")) },
      ],
      actions: (p) => [
        button(t("server.dns-partners.show"), () => zones(p), { about: p.name }),
        button(t("server.dns-partners.change"), () => change(p), { about: p.name }),
        button(t("server.dns-partners.remove"), () => remove(p), { about: p.name, kind: "danger" }),
      ],
    },
    view,
  );
});

function direction(p) {
  if (p.sends) return t("server.dns-partners.onlysends");
  return t(p.receives ? "server.dns-partners.onlyreceives" : "server.dns-partners.neither");
}
const flags = (v) => ({ ...v, sends: v.sends ? 1 : 0, receives: v.receives ? 1 : 0 });

const fields = (p) => [
  { name: "name", label: t("server.dns-partners.server"), required: true, value: p.name, hint: t("server.dns-partners.serverhint") },
  { name: "address", label: t("server.dns-partners.address"), kind: "code", required: true, value: p.address, hint: t("server.dns-partners.addresshint") },
  { name: "port", label: t("server.dns-partners.port"), kind: "number", min: 1, max: 65535, required: true, value: p.port ?? 53 },
  { name: "sends", label: t("server.dns-partners.sends"), kind: "checkbox", value: p.sends ?? true },
  { name: "receives", label: t("server.dns-partners.receives"), kind: "checkbox", value: p.receives ?? true },
];

/** The first server makes the key, and the second one gets it. */
function add(hasKey) {
  const key = { name: "key", label: t("server.dns-partners.key"), kind: "password", autocomplete: "off", required: true, hint: t("server.dns-partners.keyhint") };
  ask({
    title: t(hasKey ? "server.dns-partners.enter" : "server.dns-partners.add"),
    text: t(hasKey ? "server.dns-partners.entertext" : "server.dns-partners.addtext"),
    fields: [...fields({}), hasKey && key].filter(Boolean),
    submit: t(hasKey ? "server.dns-partners.enter" : "server.dns-partners.add"),
    run: async (v) => {
      const made = (await whm("panelkeel_add_dns_partner", flags(v))).data;
      return async () => {
        if (made.key) reveal({ title: t("server.dns-partners.keytitle", { name: v.name }), text: t("server.dns-partners.keytext"), items: [[t("server.dns-partners.key"), made.key, true]] });
        else say(t("server.dns-partners.added", { name: v.name }));
        await everything.reload();
      };
    },
  });
}

function change(p) {
  ask({
    title: t("server.dns-partners.changetitle", { name: p.name }),
    text: t("server.dns-partners.changetext"),
    fields: fields({ ...p, sends: Boolean(p.sends), receives: Boolean(p.receives) }),
    submit: t("server.dns-partners.save"),
    run: async (v) => {
      await whm("panelkeel_change_dns_partner", { id: p.id, ...flags(v) });
      say(t("server.dns-partners.saved", { name: v.name }));
      return everything.reload;
    },
  });
}

function remove(p) {
  ask({
    title: t("server.dns-partners.removetitle", { name: p.name }),
    text: t("server.dns-partners.removetext"),
    submit: t("server.dns-partners.remove"),
    danger: true,
    run: async () => {
      say((await whm("panelkeel_remove_dns_partner", { id: p.id })).reason);
      return everything.reload;
    },
  });
}

async function check() {
  source = "panelkeel_check_dns_partners";
  await everything.reload();
}

async function zones(p) {
  try {
    const { zones: taken, refused } = (await whm("panelkeel_dns_partner_zones", { id: p.id })).data;
    const rows = [...taken.map((zone) => ({ zone, reason: "" })), ...refused];
    window({
      title: t("server.dns-partners.showtitle", { name: p.name }),
      content: table({
        name: t("server.dns-partners.zones"),
        rows,
        empty: t("server.dns-partners.nozones"),
        find: t("server.dns-partners.find"),
        columns: [
          { name: t("server.dns-partners.zone"), value: (z) => z.zone, show: (z) => code(z.zone) },
          {
            name: t("server.dns-partners.state"),
            value: (z) => z.reason || t("server.dns-partners.copied"),
            show: (z) => (z.reason ? [badge("warn", t("server.dns-partners.nottaken")), " ", z.reason] : badge("good", t("server.dns-partners.copied"))),
            wide: true,
          },
        ],
      }),
    });
  } catch (error) {
    say(error.message, "bad");
  }
}

show(everything);
