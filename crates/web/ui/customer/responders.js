import { badge, button, code, each, el, t, timeOf } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { addressFields, mailbox, mailDomains, mailHost, noServer, typed } from "../shared/mail.js";

const view = memory();
let domains;

const list = area(async () => {
  let host;
  [host, domains] = await Promise.all([mailHost(), mailDomains()]);
  const found = (await each(domains, (domain) => uapi("Email/list_auto_responders", { domain }))).flat();
  const rows = await each(found, async ({ email }) => ({ address: email, ...(await uapi("Email/get_auto_responder", { email })) }));
  // A mailbox has one answer at most.
  const create = () => !(mailbox && rows.length > 0) && button(t("customer.responders.create"), () => edit(), { kind: "main" });
  return [
    noServer(host),
    table(
      {
        name: t("customer.responders.name"),
        rows,
        empty: empty(t("customer.responders.none"), create()),
        find: t("customer.responders.find"),
        create: create(),
        columns: [
          { name: t("email.address"), value: (r) => r.address, show: (r) => code(r.address) },
          { name: t("customer.responders.subject"), value: (r) => r.subject, wide: true },
          { name: t("customer.responders.when"), value: (r) => r.start, show: when },
        ],
        actions: (r) => [
          button(t("customer.responders.change"), () => edit(r), { about: r.address }),
          button(t("customer.responders.delete"), () => remove(r.address), { about: r.address, kind: "danger" }),
        ],
      },
      view,
    ),
  ];
});

function when(r) {
  const now = Date.now() / 1000;
  const over = r.stop && r.stop <= now;
  const state = over ? badge("info", t("customer.responders.over")) : r.start > now ? badge("info", t("customer.responders.later")) : badge("good", t("customer.responders.on"));
  return [
    state,
    r.start > 0 && el("p", { class: "hint" }, t("customer.responders.from"), " ", timeOf(r.start)),
    r.stop > 0 && el("p", { class: "hint" }, t("customer.responders.until"), " ", timeOf(r.stop)),
  ];
}

/** Between a Unix time and the field for a day and a time, which uses the time of this computer. */
const toField = (unix) => (unix ? new Date((unix - new Date(unix * 1000).getTimezoneOffset() * 60) * 1000).toISOString().slice(0, 16) : "");
const fromField = (text) => (text ? Math.floor(new Date(text).getTime() / 1000) : 0);

/** The browser has a field for a moment that the kit does not need elsewhere. */
function moment(name, label, value, hint) {
  const made = field({ name, label, value: "", hint });
  const input = made.querySelector("input");
  input.type = "datetime-local";
  input.value = toField(value);
  return made;
}

function edit(r) {
  const address = r?.address ?? mailbox;
  ask({
    title: r ? t("customer.responders.changetitle", { address }) : t("customer.responders.create"),
    fields: [
      ...(address ? [] : addressFields(domains, t("email.address"))),
      { name: "from", label: t("customer.responders.sender"), required: true, most: 200, value: r ? r.from || address : "", hint: t("customer.responders.senderhint") },
      { name: "subject", label: t("customer.responders.subject"), required: true, most: 500, value: r?.subject },
      { name: "body", label: t("customer.responders.body"), kind: "textarea", required: true, value: r?.body, hint: t("customer.responders.bodyhint") },
      { name: "is_html", label: t("customer.responders.html"), kind: "checkbox", value: Boolean(r?.is_html) },
      { name: "interval", label: t("customer.responders.interval"), kind: "number", required: true, min: 0, value: r?.interval ?? 24, hint: t("customer.responders.intervalhint") },
      moment("start", t("customer.responders.start"), r?.start),
      moment("stop", t("customer.responders.stop"), r?.stop, t("customer.responders.timehint")),
    ],
    submit: r ? t("customer.responders.save") : t("customer.responders.create"),
    run: async (v) => {
      const email = address || typed(v);
      // The server replaces an answer without asking.
      if (!address && (await uapi("Email/list_auto_responders", { domain: v.domain })).some((x) => x.email === email.toLowerCase())) {
        throw new Error(t("customer.responders.exists", { address: email }));
      }
      const times = { start: fromField(v.start), stop: fromField(v.stop) };
      await uapi("Email/add_auto_responder", { ...v, ...times, email, domain: email.split("@")[1], is_html: v.is_html ? 1 : 0 });
      say(t("customer.responders.saved", { address: email }));
      return list.reload;
    },
  });
}

function remove(address) {
  ask({
    title: t("customer.responders.deletetitle", { address }),
    text: t("customer.responders.deletetext"),
    submit: t("customer.responders.delete"),
    danger: true,
    run: async () => {
      await uapi("Email/delete_auto_responder", { email: address });
      say(t("customer.responders.deleted", { address }));
      return list.reload;
    },
  });
}

show(list);
