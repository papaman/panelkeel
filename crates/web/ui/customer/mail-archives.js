import { badge, button, bytes, code, el, link, may, note, t } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailHost, noServer } from "../shared/mail.js";

const view = memory();
let kinds;
/** "" is off, 0 is for ever. */
const words = (days) => (days === "" ? t("customer.mail-archives.off") : days > 0 ? t("customer.mail-archives.days", { days }) : t("customer.mail-archives.forever"));
const daysOf = (d, kind) => (d[`archive_${kind}`] ? Math.max(0, Number(d[`archive_${kind}_retain_days`])) : "");
const fields = (now) => kinds.map(([kind, name]) => ({
  name: kind, label: name, kind: "number", min: 0, max: 36500, value: now(kind), hint: t("customer.mail-archives.dayshint"),
}));

const all = area(async () => {
  const [host, types, domains, defaults] = await Promise.all([
    mailHost(),
    uapi("Email/get_archiving_types"),
    uapi("Email/get_archiving_configuration"),
    uapi("Email/get_archiving_default_configuration"),
  ]);
  const own = { incoming: t("customer.mail-archives.incoming"), outgoing: t("customer.mail-archives.outgoing"), mailman: t("customer.mail-archives.lists") };
  // Without mailing lists on the server, that kind is not offered.
  kinds = Object.keys(own).filter((k) => types.some((given) => k in given)).map((k) => [k, own[k]]);
  const first = (kind) => {
    const row = defaults.find((d) => d.direction === kind);
    return row?.enabled ? Math.max(0, row.retention_period) : "";
  };
  return [
    noServer(host),
    note("info", t("customer.mail-archives.privacy")),
    section(
      t("customer.mail-archives.domains"),
      { about: t("customer.mail-archives.domainsabout") },
      table(
        {
          name: t("customer.mail-archives.domains"),
          rows: domains,
          empty: empty(t("email.nodomains")),
          find: t("email.finddomain"),
          columns: [
            { name: t("email.domain"), value: (d) => d.domain, show: (d) => code(d.domain) },
            ...kinds.map(([kind, name]) => ({
              name,
              value: (d) => words(daysOf(d, kind)),
              show: (d) => badge(daysOf(d, kind) === "" ? "info" : "good", words(daysOf(d, kind))),
            })),
            { name: t("customer.mail-archives.size"), value: (d) => Number(d.diskused), show: (d) => bytes(Number(d.diskused)), number: true },
          ],
          actions: (d) => [
            button(t("customer.mail-archives.change"), () => change(d), { about: d.domain }),
            may("filemanager") && link(t("customer.mail-archives.look"), screenAt("files", { dir: `mail/archive/${d.domain}` }), d.domain),
          ].filter(Boolean),
        },
        view,
      ),
      el("p", { class: "hint" }, t("customer.mail-archives.read")),
    ),
    section(
      t("customer.mail-archives.new"),
      { about: t("customer.mail-archives.newabout"), actions: button(t("customer.mail-archives.change"), () => changeDefault(first), { about: t("customer.mail-archives.new") }) },
      el("ul", { class: "plain" }, kinds.map(([kind, name]) => el("li", {}, `${name}: ${words(first(kind))}`))),
    ),
  ];
});

function change(d) {
  ask({
    title: t("customer.mail-archives.title", { domain: d.domain }),
    text: t("customer.mail-archives.text"),
    fields: fields((kind) => daysOf(d, kind)),
    submit: t("customer.mail-archives.save"),
    run: async (v) => {
      // An empty value ends it.
      const rows = await uapi("Email/set_archiving_configuration", { domains: d.domain, ...v }, { empty: true });
      const wrong = rows.find((r) => !r.status);
      if (wrong) throw new Error(wrong.statusmsg);
      say(t("customer.mail-archives.saved", { domain: d.domain }));
      return all.reload;
    },
  });
}

function changeDefault(now) {
  ask({
    title: t("customer.mail-archives.new"),
    fields: fields(now),
    submit: t("customer.mail-archives.save"),
    run: async (v) => {
      await uapi("Email/set_archiving_default_configuration", v, { empty: true });
      say(t("customer.mail-archives.savednew"));
      return all.reload;
    },
  });
}

show(all);
