import { badge, button, code, el, link, many, note, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask, show as open } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailbox } from "../shared/mail.js";

const email = mailbox || query("mailbox");
const call = (name, params = {}) => uapi(`BoxTrapper/${name}`, { email, ...params });
const view = memory({ sort: 2, down: true });
const LISTS = ["allowlist", "blocklist", "ignorelist"];
const lines = (text) => text.split("\n").map((l) => l.trim()).filter(Boolean);
// An empty list still has to say which list it is.
const values = (all) => (all.length > 0 ? all : [""]);

const waiting = area(async () => {
  const [on, rows] = await Promise.all([call("get_status"), call("list_queued_messages")]);
  return [
    mailbox && section(
      t("customer.unknown-senders.state"),
      { about: t("customer.unknown-senders.how"), actions: button(t(on === 1 ? "customer.unknown-senders.turnoff" : "customer.unknown-senders.turnon"), () => turn(on !== 1), { kind: on === 1 ? "" : "main" }) },
      el("p", {}, badge(on === 1 ? "good" : "info", t(on === 1 ? "customer.unknown-senders.on" : "customer.unknown-senders.off"))),
    ),
    on !== 1 && note("info", el("p", {}, t("customer.unknown-mailbox.off"))),
    section(
      t("customer.unknown-mailbox.waiting"),
      { about: t("customer.unknown-mailbox.waitingabout"), actions: button(t("customer.unknown-mailbox.log"), log) },
      table(
        {
          name: t("customer.unknown-mailbox.waiting"),
          rows,
          empty: empty(t("customer.unknown-mailbox.none")),
          find: t("customer.unknown-mailbox.find"),
          columns: [
            { name: t("customer.unknown-mailbox.from"), value: (m) => m.from, show: (m) => (m.from ? code(m.from) : t("customer.unknown-mailbox.nobody")) },
            { name: t("customer.unknown-mailbox.subject"), value: (m) => m.subject, wide: true },
            { name: t("customer.unknown-mailbox.since"), value: (m) => m.time, show: (m) => timeOf(m.time) },
          ],
          actions: (m) => [
            button(t("customer.unknown-mailbox.read"), () => read(m), { about: m.subject }),
            button(t("customer.unknown-mailbox.deliver"), () => decide(m, "deliver"), { about: m.subject }),
            button(t("customer.unknown-mailbox.decide"), () => choose(m), { about: m.subject }),
          ],
        },
        view,
      ),
    ),
  ];
});

/** In a hosting account, the list of mailboxes has this. */
async function turn(on) {
  try {
    await call("set_status", { enabled: on ? 1 : 0 });
    say(t(on ? "customer.unknown-senders.nowon" : "customer.unknown-senders.nowoff", { mailbox }));
  } catch (error) {
    say(error.message, "bad");
  }
  await waiting.reload();
}

async function decide(m, action) {
  const [done] = await call("process_messages", { action, queuefile: m.queuefile });
  if (done.failed) say(done.reason, "bad");
  else say(many(`customer.unknown-mailbox.done.${action}`, done.matches.length) + (done.reason ? ` ${done.reason}` : ""), done.reason ? "warn" : "good");
  await waiting.reload();
}

function choose(m) {
  const choices = m.from ? ["whitelist", "deliverall", "delete", "deleteall", "blacklist", "ignore"] : ["deliver", "delete"];
  ask({
    title: t("customer.unknown-mailbox.choose"),
    text: [m.from && el("p", {}, code(m.from)), el("p", {}, m.subject)],
    fields: [{
      name: "action", label: t("customer.unknown-mailbox.what"), kind: "select",
      options: choices.map((c) => [c, t(`customer.unknown-mailbox.actions.${c}`)]),
    }],
    submit: t("customer.unknown-mailbox.go"),
    run: ({ action }) => decide(m, action),
  });
}

async function read(m) {
  try {
    const { content } = await call("get_message", { queuefile: m.queuefile });
    open({ title: m.subject || t("customer.unknown-mailbox.message"), content: [el("p", {}, t("customer.unknown-mailbox.start")), el("pre", { tabindex: "0" }, content)] });
  } catch (error) {
    say(error.message, "bad");
  }
}

async function log() {
  try {
    const { lines: all } = await call("get_log");
    open({ title: t("customer.unknown-mailbox.today"), content: all.length > 0 ? el("pre", { tabindex: "0" }, all.join("\n")) : el("p", {}, t("customer.unknown-mailbox.nolog")) });
  } catch (error) {
    say(error.message, "bad");
  }
}

const settings = area(async () => {
  const s = await call("get_configuration");
  return section(
    t("customer.unknown-mailbox.settings"),
    {},
    form({
      fields: [
        { name: "from_name", label: t("customer.unknown-mailbox.namelabel"), value: s.from_name, most: 100, hint: t("customer.unknown-mailbox.namehint") },
        { name: "from_addresses", label: t("customer.unknown-mailbox.addresses"), kind: "code", required: true, value: s.from_addresses, hint: t("customer.unknown-mailbox.addresseshint") },
        { name: "queue_days", label: t("customer.unknown-mailbox.days"), kind: "number", required: true, min: 1, max: 365, value: s.queue_days },
        { name: "spam_score", label: t("customer.unknown-mailbox.score"), kind: "code", required: true, pattern: "-?[0-9]{1,2}(\\.[0-9])?", value: String(s.spam_score), hint: t("customer.unknown-mailbox.scorehint") },
        { name: "enable_auto_whitelist", label: t("customer.unknown-mailbox.recipients"), kind: "checkbox", value: s.enable_auto_whitelist === 1 },
        { name: "whitelist_by_association", label: t("customer.unknown-mailbox.association"), kind: "checkbox", value: s.whitelist_by_association === 1 },
      ],
      submit: t("customer.unknown-mailbox.save"),
      run: async (v) => {
        // Something empty stays out of a request, which would keep the old name.
        await call("save_configuration", { ...v, from_name: v.from_name || " ", enable_auto_whitelist: v.enable_auto_whitelist ? 1 : 0, whitelist_by_association: v.whitelist_by_association ? 1 : 0 });
        say(t("customer.unknown-mailbox.saved"));
        await settings.reload();
      },
    }),
  );
});

/** A plain address becomes a rule for exactly this address, as the server writes them, and is shown as an address again. */
const rule = (line) => (/^[^\s@]+@[^\s@]+$/.test(line) ? `from ^${line.replace(/[.*+?^${}()|[\]\\@]/g, "\\$&")}$` : line);
const plain = (made) => {
  const address = made.replace(/^from \^(.*)\$$/, "$1").replace(/\\(.)/g, "$1");
  return rule(address) === made ? address : made;
};

const senders = area(async () => {
  const [forwarders, ...lists] = await Promise.all([call("get_forwarders"), ...LISTS.map((l) => call(`get_${l}`))]);
  return section(
    t("customer.unknown-mailbox.senders"),
    { about: t("customer.unknown-mailbox.sendersabout") },
    form({
      fields: [
        ...LISTS.map((l, i) => ({ name: l, label: t(`customer.unknown-mailbox.${l}`), kind: "textarea", rows: 5, value: lists[i].map(plain).join("\n"), hint: t(`customer.unknown-mailbox.${l}hint`) })),
        { name: "forwarders", label: t("customer.unknown-mailbox.forwarders"), kind: "textarea", rows: 3, value: forwarders.join("\n"), hint: t("customer.unknown-mailbox.forwardershint") },
      ],
      submit: t("customer.unknown-mailbox.save"),
      run: async (v) => {
        for (const l of LISTS) await call(`set_${l}`, { rules: values(lines(v[l]).map(rule)) });
        await call("set_forwarders", { forwarder: values(lines(v.forwarders)) });
        say(t("customer.unknown-mailbox.saved"));
        await senders.reload();
      },
    }),
  );
});

const texts = area(async () => {
  // In the order in which a sender meets them.
  const order = ["verify", "verifyreleased", "returnverify", "blacklist"];
  const names = (await uapi("BoxTrapper/list_email_templates")).sort((a, b) => order.indexOf(a) - order.indexOf(b));
  return section(
    t("customer.unknown-mailbox.texts"),
    { about: t("customer.unknown-mailbox.textsabout") },
    el("div", { class: "row" }, names.map((n) => button(t(`customer.unknown-mailbox.templates.${n}`), () => edit(n)))),
  );
});

async function edit(template) {
  const name = t(`customer.unknown-mailbox.templates.${template}`);
  let box;
  const reset = button(t("customer.unknown-mailbox.reset"), async () => {
    try {
      await call("reset_email_template", { template });
      box.close();
      say(t("customer.unknown-mailbox.wasreset"));
    } catch (error) {
      say(error.message, "bad");
    }
  });
  try {
    const contents = await call("get_email_template", { template });
    box = ask({
      title: name,
      text: [t("customer.unknown-mailbox.variables"), reset],
      fields: [{ name: "contents", label: t("customer.unknown-mailbox.text"), kind: "textarea", rows: 14, required: true, value: contents }],
      submit: t("customer.unknown-mailbox.save"),
      run: async (v) => {
        await call("save_email_template", { template, ...v });
        say(t("customer.unknown-mailbox.saved"));
      },
    });
  } catch (error) {
    say(error.message, "bad");
  }
}

show(
  !mailbox && el("p", { class: "back" }, link(t("customer.unknown-mailbox.back"), screenAt("unknown-senders"))),
  email ? [!mailbox && el("p", {}, badge("info", email)), waiting, senders, settings, texts] : note("warn", el("p", {}, t("customer.unknown-mailbox.missing"))),
);
