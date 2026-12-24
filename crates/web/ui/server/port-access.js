import { badge, button, code, el, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const kinds = { accept: "good", drop: "bad", reject: "warn" };
const services = {
  21: "FTP", 22: "SSH", 25: "SMTP", 465: "SMTP", 587: "SMTP", 110: "POP3", 995: "POP3", 143: "IMAP", 993: "IMAP",
  2082: "customer", 2083: "customer", 2086: "server", 2087: "server", 2095: "webmail", 2096: "webmail",
};
const service = (port) => {
  const name = services[port];
  return name && (/^[a-z]/.test(name) ? t(`server.port-access.services.${name}`) : name);
};
const word = (r) => t(`server.port-access.actions.${r.action}`);
const place = (r) => r.from ?? t("server.port-access.everywhere");

/** Saves the whole list, because the order counts. The server refuses one that shuts out this browser. */
async function save(all, done) {
  await whm("panelkeel_set_port_rules", { rules: JSON.stringify(all) });
  say(done);
}

async function change(all, done) {
  try {
    await save(all, done);
  } catch (error) {
    say(error.message, "bad");
  }
  await rules.reload();
}

const rules = area(async () => {
  const all = (await whm("panelkeel_port_rules")).data.rules;
  const rows = all.map((r, i) => ({ ...r, i }));
  const moved = (from, to) => {
    const next = [...all];
    next.splice(to, 0, ...next.splice(from, 1));
    return next;
  };
  const about = (r) => `${r.port} ${place(r)}`;
  return section(
    t("server.port-access.rules"),
    { about: t("server.port-access.rulesabout"), actions: button(t("server.port-access.add"), () => add(all), { kind: "main" }) },
    table(
      {
        name: t("server.port-access.rules"),
        rows,
        empty: empty(t("server.port-access.none")),
        find: t("server.port-access.find"),
        columns: [
          { name: t("server.port-access.order"), value: (r) => r.i + 1, number: true },
          { name: t("server.port-access.port"), value: (r) => `${r.port} ${r.protocol} ${service(r.port) ?? ""}`, sort: (r) => r.port, show: (r) => [code(`${r.port}/${r.protocol}`), " ", service(r.port)] },
          { name: t("server.port-access.from"), value: place, show: (r) => (r.from ? code(r.from) : place(r)) },
          { name: t("server.port-access.action"), value: word, show: (r) => badge(kinds[r.action], word(r)) },
          { name: t("server.port-access.comment"), value: (r) => r.comment, wide: true },
        ],
        actions: (r) => [
          r.i > 0 && button(t("server.port-access.up"), () => change(moved(r.i, r.i - 1), t("server.port-access.moved")), { about: about(r) }),
          button(t("server.port-access.remove"), () => change(all.filter((_, i) => i !== r.i), t("server.port-access.removed")), { about: about(r), kind: "danger" }),
        ],
      },
      view,
    ),
    el("p", { class: "about" }, t("server.port-access.rescue"), " ", code("panelkeel-rescue")),
  );
});

function add(all) {
  ask({
    title: t("server.port-access.add"),
    text: t("server.port-access.addtext"),
    fields: [
      { name: "port", label: t("server.port-access.port"), kind: "number", min: 1, max: 65535, required: true, hint: t("server.port-access.porthint") },
      { name: "protocol", label: t("server.port-access.protocol"), kind: "select", options: [["tcp", "TCP"], ["udp", "UDP"]] },
      { name: "from", label: t("server.port-access.from"), kind: "code", hint: t("server.port-access.fromhint") },
      { name: "action", label: t("server.port-access.action"), kind: "select", options: ["accept", "drop", "reject"].map((action) => [action, word({ action })]) },
      { name: "comment", label: t("server.port-access.comment"), most: 200 },
    ],
    submit: t("server.port-access.add"),
    run: async (v) => {
      // A single address is a network with one member.
      const from = !v.from ? null : v.from.includes("/") ? v.from : `${v.from}/${v.from.includes(":") ? 128 : 32}`;
      await save([...all, { ...v, port: Number(v.port), from }], t("server.port-access.added"));
      return rules.reload;
    },
  });
}

show(rules);
