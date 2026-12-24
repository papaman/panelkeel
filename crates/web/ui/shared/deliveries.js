// What became of messages, for customers and administrators.
// `server` has `search(filter)`, which returns { rows, cut }, and `trace(address)`, which returns the way of an address,
// or none for people who may not ask. `address` is the only one that the owner of a mailbox may ask about.
import { badge, button, bytes, code, el, facts, note, t, timeOf } from "../kit/dom.js";
import { screenAt } from "../kit/api.js";
import { show as showDialog } from "../kit/dialog.js";
import { field, form } from "../kit/form.js";
import { area, empty, query, section } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const KINDS = {
  success: ["good", t("deliveries.success")],
  inprogress: ["info", t("deliveries.inprogress")],
  defer: ["warn", t("deliveries.defer")],
  failure: ["bad", t("deliveries.failure")],
};
const kindOf = (d) => KINDS[d.type] ?? KINDS.inprogress;
export const SPANS = [["86400", t("deliveries.day")], ["259200", t("deliveries.threedays")], ["864000", t("deliveries.all")]];
/** The span of an address, or the first. */
export const spanOf = (text, most = SPANS[0][0]) => (SPANS.some(([s]) => s === text) ? text : most);
export const since = (span) => Math.floor(Date.now() / 1000) - Number(span);

/** `people`: whether several accounts are in the list. */
export function deliveries(server, { people = false } = {}) {
  const names = ["recipient", "sender", ...(people ? ["user", "host"] : []), "kind"];
  const chosen = { ...Object.fromEntries(names.map((n) => [n, query(n)])), span: spanOf(query("span"), "864000") };
  if (!KINDS[chosen.kind]) chosen.kind = "";
  const view = memory({ down: true });
  /** Each search is an address of its own, so that the way back works. */
  const open = (values) => {
    const next = Object.fromEntries(Object.entries({ ...chosen, ...values }).filter(([, v]) => v));
    location.assign(screenAt("mail-delivery", next));
  };

  const list = area(async () => {
    const { kind, span, ...rest } = chosen;
    const { rows, cut } = await server.search({ ...rest, ...(kind && { [kind]: 1 }), starttime: since(span) });
    return [
      cut && note("info", t("deliveries.cut")),
      table(
        {
          name: t("deliveries.list"),
          rows,
          empty: empty(t("deliveries.none")),
          columns: [
            { name: t("deliveries.time"), value: (d) => d.actionunixtime, show: (d) => timeOf(d.actionunixtime) },
            { name: t("deliveries.from"), value: (d) => d.sender, show: (d) => [sender(d), people && d.user && el("p", { class: "hint" }, t("deliveries.account", { user: d.user }))], wide: true },
            { name: t("deliveries.to"), value: (d) => d.recipient, show: (d) => code(d.recipient), wide: true },
            { name: t("deliveries.state"), value: (d) => kindOf(d)[1], show: (d) => badge(...kindOf(d)) },
          ],
          actions: (d) => button(t("deliveries.details"), () => details(d, people), { about: `${d.recipient} ${d.msgid}` }),
        },
        view,
      ),
    ];
  });

  const search = form({
    fields: [
      { name: "recipient", label: t("deliveries.to"), kind: "search", value: chosen.recipient, hint: t("deliveries.parthint") },
      { name: "sender", label: t("deliveries.from"), kind: "search", value: chosen.sender },
      people && { name: "user", label: t("deliveries.useraccount"), kind: "search", value: chosen.user },
      people && { name: "host", label: t("deliveries.host"), kind: "search", value: chosen.host },
      { name: "kind", label: t("deliveries.state"), kind: "select", options: [["", t("deliveries.any")], ...Object.entries(KINDS).map(([k, [, text]]) => [k, text])], value: chosen.kind },
      { name: "span", label: t("deliveries.span"), kind: "select", options: SPANS, value: chosen.span },
    ],
    submit: t("deliveries.search"),
    run: async (values) => open(values),
  });

  const result = el("div", { class: "area", role: "status" });
  const trace = form({
    fields: [{ name: "address", label: t("email.address"), kind: "code", required: true, value: server.address, hint: t(server.address ? "webmail.mail-delivery.tracehint" : "deliveries.tracehint") }],
    submit: t("deliveries.trace"),
    kind: "",
    run: async ({ address }) => {
      result.replaceChildren();
      result.replaceChildren(el("h3", {}, t("deliveries.way", { address })), el("ul", {}, steps(await server.trace(address))));
    },
  });

  return [
    section(t("deliveries.search"), {}, search),
    section(t("deliveries.list"), { about: t("deliveries.listabout") }, list),
    server.trace && section(t("deliveries.tracetitle"), { about: t("deliveries.traceabout") }, trace, result),
  ];
}

/** Reports about failed deliveries have no sender, so that nobody answers them. */
const sender = (d) => (d.sender ? code(d.sender) : t("deliveries.report"));

function details(d, people) {
  const optional = (name, value) => value && [name, code(value)];
  const from = [d.senderhost, d.senderip && `[${d.senderip}]`].filter(Boolean).join(" ");
  const to = [d.host, d.ip && `[${d.ip}]`].filter(Boolean).join(" ");
  showDialog({
    title: t("deliveries.detailstitle"),
    content: [
      facts([
        [t("deliveries.state"), badge(...kindOf(d))],
        [t("deliveries.accepted"), timeOf(d.sendunixtime)],
        [t("deliveries.time"), timeOf(d.actionunixtime)],
        [t("deliveries.from"), sender(d)],
        optional(t("deliveries.login"), d.senderauth),
        optional(t("deliveries.fromhost"), from),
        [t("deliveries.to"), code(d.recipient)],
        d.deliveredto !== d.recipient && optional(t("deliveries.deliveredto"), d.deliveredto),
        optional(t("deliveries.host"), to),
        people && optional(t("deliveries.useraccount"), d.user),
        [t("deliveries.size"), bytes(d.size)],
        [t("deliveries.number"), code(d.msgid)],
      ]),
      d.message && el("div", {}, el("h3", {}, t("deliveries.message")), el("pre", {}, d.message)),
    ],
  });
}

function steps(way) {
  return way.destinations.map((to) => {
    switch (to.type) {
      case "routed":
        return el("li", {}, t("deliveries.goeson"), " ", code(to.address), el("ul", {}, steps(to)));
      case "local_delivery":
        return el("li", {}, badge("good", t("deliveries.here")), " ", code(to.mailbox));
      case "remote_delivery":
        return el("li", {}, badge("info", t("deliveries.elsewhere")), el("ul", { class: "plain" }, to.mx.map((m) => el("li", {}, code(m)))));
      case "command":
        return el("li", {}, badge("info", t("deliveries.program")), " ", code(to.command));
      case "discard":
        return el("li", {}, badge("warn", t("deliveries.discarded")));
      case "bounce":
        return el("li", {}, badge("bad", t("deliveries.refused")), ` ${to.message}`);
      default:
        return el("li", {}, badge("warn", t("deliveries.unclear")), ` ${to.message ?? ""}`);
    }
  });
}
