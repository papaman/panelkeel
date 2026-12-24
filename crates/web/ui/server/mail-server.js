import { badge, button, code, el, explain, facts, note, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";

/** In the order of the screen. An option of a part that is not named here comes last. */
const PARTS = [
  ["connections", t("server.mail-server.connections")],
  ["checks", t("server.mail-server.checks")],
  ["spam", t("server.mail-server.spam")],
  ["limits", t("server.mail-server.limits")],
  ["relay", t("server.mail-server.relay"), t("server.mail-server.relayabout")],
  ["mailboxes", t("server.mail-server.mailboxes")],
];
/** Texts with many entries, which need more than a line. */
const LISTS = ["blocked_hosts", "trusted_hosts", "dns_blocklists"];

const status = area(async () => {
  // The answer is the same text for a good configuration, so only the other function tells them apart.
  const answer = (await whm("validate_exim_configuration_syntax")).data;
  const broken = answer.error_msg;
  return [
    facts([[t("server.mail-server.configuration"), broken ? badge("bad", t("server.mail-server.broken")) : badge("good", t("server.mail-server.valid"))]]),
    broken && note("bad", broken),
    el("div", { class: "row" },
      button(t("server.mail-server.look"), look),
      button(t("server.mail-server.repair"), repair),
      button(t("server.mail-server.reset"), reset, { kind: "danger" })),
  ];
});

function look() {
  const content = area(async () => {
    const { exim, dovecot } = (await whm("panelkeel_mail_server_text")).data;
    const file = (name, text) => el("details", {}, el("summary", {}, name), el("pre", { tabindex: "0", role: "region", "aria-label": name }, text));
    return [el("p", {}, t("server.mail-server.looktext")), file("Exim", exim), file("Dovecot", dovecot)];
  });
  showDialog({ title: t("server.mail-server.look"), content });
}

function repair() {
  ask({
    title: t("server.mail-server.repair"),
    text: t("server.mail-server.repairtext"),
    submit: t("server.mail-server.repair"),
    run: async () => {
      const { message } = (await whm("exim_configuration_check")).data;
      say(message ?? t("server.mail-server.allright"), message ? "info" : "good");
      return status.reload;
    },
  });
}

function reset() {
  ask({
    title: t("server.mail-server.reset"),
    text: t("server.mail-server.resettext"),
    submit: t("server.mail-server.reset"),
    danger: true,
    run: async () => {
      await whm("panelkeel_reset_mail_server_options");
      say(t("server.mail-server.resetdone"));
      return options.reload;
    },
  });
}

function input(o) {
  const made = { name: o.key, label: explain("mailoptions", o.key) || o.key, value: o.value };
  switch (o.type) {
    case "flag":
      return { ...made, kind: "checkbox", value: o.value === "1" };
    case "number":
      return { ...made, kind: "number", required: true, min: o.least, max: o.most, hint: t("server.mail-server.usual", { value: o.default }) };
    case "choice":
      return { ...made, kind: "select", options: o.choices };
    default:
      return LISTS.includes(o.key) ? { ...made, kind: "textarea", rows: 3, value: o.value.split(" ").join("\n"), hint: t("server.mail-server.lines") } : { ...made, kind: "code" };
  }
}

const options = area(async () => {
  const { options: all, relay_password_set: known } = (await whm("panelkeel_mail_server_options")).data;
  const parts = [...PARTS, ...[...new Set(all.map((o) => o.part))].filter((p) => !PARTS.some(([name]) => name === p)).map((p) => [p, p])];
  return parts.map(([part, title, about]) => {
    const own = all.filter((o) => o.part === part);
    if (!own.length) return null;
    const password = part === "relay" && {
      name: "relay_password", label: t("server.mail-server.password"), kind: "password", autocomplete: "new-password",
      hint: t(known ? "server.mail-server.passwordkept" : "server.mail-server.passwordnone"),
    };
    return section(title, { about }, form({
      fields: [...own.map(input), password],
      submit: t("server.mail-server.save"),
      run: async (v) => {
        const values = {};
        for (const o of own) {
          const value = o.type === "flag" ? String(Number(v[o.key])) : LISTS.includes(o.key) ? v[o.key].split(/[\s,;]+/).filter(Boolean).join(" ") : v[o.key];
          if (value !== o.value) values[o.key] = value;
        }
        if (v.relay_password) values.relay_password = v.relay_password;
        // Without a server to pass mail to, its password has no use.
        else if (known && values.relay_host === "") values.relay_password = "";
        if (Object.keys(values).length) await whm("panelkeel_set_mail_server_options", values, { empty: true });
        say(t("server.mail-server.saved"));
        await options.reload();
      },
    }));
  });
});

const sending = area(async () => {
  const { settings } = (await whm("panelkeel_settings")).data;
  const now = settings.find((s) => s.key === "smtpmailgidonly");
  return form({
    fields: [{ name: "on", label: t("server.mail-server.only"), kind: "checkbox", value: now.value === "1", hint: t("server.mail-server.onlyhint") }],
    submit: t("server.mail-server.save"),
    run: async ({ on }) => {
      await whm("set_tweaksetting", { module: now.module, key: now.key, value: Number(on) });
      say(t("server.mail-server.saved"));
      await sending.reload();
    },
  });
});

const filter = area(async () => {
  const now = (await whm("panelkeel_spam_service")).data;
  const number = (name, label, least, most) => ({ name, label, kind: "number", required: true, min: least, max: most, value: now[name] });
  return form({
    fields: [
      number("maxchildren", t("server.mail-server.children"), 1, 500),
      number("maxconnperchild", t("server.mail-server.perchild"), 1, 100000),
      number("timeoutchild", t("server.mail-server.childtime"), 1, 3600),
      number("timeouttcp", t("server.mail-server.tcptime"), 1, 3600),
    ],
    submit: t("server.mail-server.save"),
    run: async (v) => {
      await whm("save_spamd_config", v);
      say(t("server.mail-server.saved"));
      await filter.reload();
    },
  });
});

show(
  section(t("server.mail-server.state"), {}, status),
  options,
  section(t("server.mail-server.sending"), { about: t("server.mail-server.sendingabout") }, sending),
  section(t("server.mail-server.service"), { about: t("server.mail-server.serviceabout") }, filter),
);
