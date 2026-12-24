import { button, code, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const names = new Intl.DisplayNames(document.documentElement.lang, { type: "region", fallback: "code" });
/** Some codes of the list, such as A1, are no country. */
function country(code) {
  try {
    return names.of(code);
  } catch {
    return code;
  }
}
const views = { countries: memory(), domains: memory() };

const countries = area(async () => {
  const { blocked, known } = (await whm("panelkeel_mail_countries")).data;
  if (!known.length) return empty(t("server.mail-blocking.nolist"));
  const free = known.filter((c) => !blocked.includes(c)).map((c) => [c, `${country(c)} (${c})`]).sort((a, b) => a[1].localeCompare(b[1]));
  const block = () => ask({
    title: t("server.mail-blocking.blockcountry"),
    text: t("server.mail-blocking.countrytext"),
    fields: [{ name: "country_code", label: t("server.mail-blocking.country"), kind: "select", options: free }],
    submit: t("server.mail-blocking.block"),
    danger: true,
    run: async (v) => {
      await whm("block_incoming_email_from_country", v);
      say(t("server.mail-blocking.blocked", { name: country(v.country_code) }));
      return countries.reload;
    },
  });
  const add = button(t("server.mail-blocking.blockcountry"), block, { kind: "main" });
  return table(
    {
      name: t("server.mail-blocking.countries"),
      rows: blocked,
      empty: empty(t("server.mail-blocking.nocountries"), add),
      create: add,
      find: t("server.mail-blocking.find"),
      columns: [
        { name: t("server.mail-blocking.country"), value: country },
        { name: t("server.mail-blocking.code"), value: (c) => c, show: (c) => code(c) },
      ],
      actions: (c) => button(t("server.mail-blocking.allow"), () => allow("country", c, countries), { about: country(c) }),
    },
    views.countries,
  );
});

const domains = area(async () => {
  const rows = (await whm("list_blocked_incoming_email_domains")).data.domains;
  const block = () => ask({
    title: t("server.mail-blocking.blockdomain"),
    text: t("server.mail-blocking.domaintext"),
    fields: [{ name: "domains", label: t("server.mail-blocking.domainnames"), kind: "textarea", rows: 4, required: true, example: "spam.example\n*.spam.example", hint: t("server.mail-blocking.domainhint") }],
    submit: t("server.mail-blocking.block"),
    danger: true,
    run: async (v) => {
      const all = v.domains.split(/[\s,]+/).filter(Boolean);
      await whm("block_incoming_email_from_domain", { domain: all });
      say(t("server.mail-blocking.blocked", { name: all.join(", ") }));
      return domains.reload;
    },
  });
  const add = button(t("server.mail-blocking.blockdomain"), block, { kind: "main" });
  return table(
    {
      name: t("server.mail-blocking.domains"),
      rows,
      empty: empty(t("server.mail-blocking.nodomains"), add),
      create: add,
      find: t("email.finddomain"),
      columns: [{ name: t("email.domain"), value: (d) => d.domain, show: (d) => code(d.domain), wide: true }],
      actions: (d) => button(t("server.mail-blocking.allow"), () => allow("domain", d.domain, domains), { about: d.domain }),
    },
    views.domains,
  );
});

/** Without a question: blocking it again is as quick. */
async function allow(kind, name, list) {
  try {
    await whm(`unblock_incoming_email_from_${kind}`, { [kind === "country" ? "country_code" : "domain"]: name });
    say(t("server.mail-blocking.allowed", { name: kind === "country" ? country(name) : name }));
    await list.reload();
  } catch (error) {
    say(error.message, "bad");
  }
}

show(
  section(t("server.mail-blocking.countries"), { about: t("server.mail-blocking.countriesabout") }, countries),
  section(t("server.mail-blocking.domains"), { about: t("server.mail-blocking.domainsabout") }, domains),
);
