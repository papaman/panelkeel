import { badge, button, code, el, explain, facts, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const identity = area(async () => {
  const i = (await whm("panelkeel_server_identity")).data.identity;
  const clock = i.time_synchronised === null ? null : i.time_synchronised ? badge("good", t("server.settings.synchronised")) : badge("warn", t("server.settings.unsynchronised"));
  const time = new Intl.DateTimeFormat(document.documentElement.lang, { dateStyle: "medium", timeStyle: "short", timeZone: i.zone }).format(new Date(i.time * 1000));
  const [first, second, third] = i.resolvers;
  return [
    section(
      t("server.settings.host"),
      { about: t("server.settings.hostabout") },
      form({
        fields: [{ name: "hostname", label: t("server.settings.hostname"), kind: "code", required: true, value: i.hostname, hint: t("server.settings.hosthint") }],
        submit: t("server.settings.hostsave"),
        run: async (v) => {
          await whm("sethostname", v);
          say(t("server.settings.hostsaved", { name: v.hostname }));
          await identity.reload();
        },
      }),
    ),
    section(
      t("server.settings.time"),
      {},
      facts([[t("server.settings.now"), time], clock && [t("server.settings.clock"), clock]]),
      form({
        fields: [{ name: "zone", label: t("server.settings.zone"), kind: "select", options: i.zones.includes(i.zone) ? i.zones : [i.zone, ...i.zones], value: i.zone }],
        submit: t("server.settings.zonesave"),
        run: async (v) => {
          say((await whm("panelkeel_set_time_zone", v)).data.note);
          await identity.reload();
        },
      }),
    ),
    section(
      t("server.settings.resolvers"),
      { about: t("server.settings.resolversabout") },
      form({
        fields: [
          { name: "nameserver1", label: t("server.settings.resolver", { number: 1 }), kind: "code", required: true, value: first },
          { name: "nameserver2", label: t("server.settings.resolver", { number: 2 }), kind: "code", required: true, value: second },
          { name: "nameserver3", label: t("server.settings.resolver", { number: 3 }), kind: "code", value: third },
        ],
        submit: t("server.settings.resolverssave"),
        run: async (v) => {
          await whm("setresolvers", v);
          say(t("server.settings.resolverssaved"));
          await identity.reload();
        },
      }),
    ),
  ];
});

const view = memory();
/** Settings are added by every part, and the newest may not have a text yet. */
const label = (s) => explain("settings", s.key) || s.key;
const shown = (s, value) => (s.type === "flag" ? t(value === "1" ? "kit.yes" : "kit.no") : value || t("server.settings.empty"));

const others = area(async () => {
  // The address for messages has a screen of its own.
  const all = (await whm("panelkeel_settings")).data.settings.filter((s) => s.key !== "CONTACTEMAIL");
  return table(
    {
      name: t("server.settings.others"),
      rows: all,
      empty: t("server.settings.none"),
      find: t("server.settings.find"),
      columns: [
        { name: t("server.settings.setting"), value: (s) => `${label(s)} ${s.key}`, show: (s) => [label(s), " ", code(s.key)], wide: true },
        { name: t("server.settings.value"), value: (s) => shown(s, s.value) },
        { name: t("server.settings.default"), value: (s) => shown(s, s.default) },
      ],
      actions: (s) => button(t("server.settings.change"), () => change(s), { about: label(s) }),
    },
    view,
  );
});

function input(s) {
  const base = { name: "value", label: label(s), value: s.value };
  switch (s.type) {
    case "flag":
      return { ...base, kind: "checkbox", value: s.value === "1" };
    case "number":
      return { ...base, kind: "number", required: true, min: s.least, max: s.most, hint: t("server.settings.range", { least: s.least, most: s.most }) };
    case "decimal":
      return { ...base, required: true, pattern: "\\d+(\\.\\d{1,2})?", hint: t("server.settings.decimal", { least: s.least, most: s.most }) };
    case "choice":
      return { ...base, kind: "select", options: s.choices };
    default:
      return base;
  }
}

function change(s) {
  ask({
    title: t("server.settings.changetitle"),
    fields: [input(s)],
    submit: t("server.settings.save"),
    run: async (v) => {
      const value = s.type === "flag" ? Number(v.value) : v.value;
      await whm("set_tweaksetting", { module: s.module, key: s.key, value });
      say(t("server.settings.saved", { name: label(s) }));
      return others.reload;
    },
  });
}

show(
  identity,
  section(t("server.settings.others"), { actions: el("a", { href: screenAt("messages") }, t("server.messages.name")) }, others),
);
