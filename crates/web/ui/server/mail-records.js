import { button, el, facts, many, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";
import { examples, mailRecords, policyField } from "../shared/mail-records.js";

const call = async (name, values) => (await whm(name, values)).data.payload;
const server = { check: (name, domains) => call(name, { domain: domains }), apply: call };
const main = (d) => ["main", "addon", "parked"].includes(d.domain_type);

const standard = area(async () => {
  const { record } = await call("get_default_dmarc_record");
  return form({
    fields: [policyField(record), examples()],
    submit: t("server.mail-records.save"),
    kind: "",
    run: async ({ policy }) => {
      await call("set_default_dmarc_record", { record: policy });
      say(t("server.mail-records.saved"));
      await standard.reload();
    },
  });
});

const mains = async () => (await whm("get_domain_info")).data.domains.filter(main);

/** What is missing on this server, all at once. A record that somebody changed stays as it is. */
const everywhere = area(async () => {
  const names = (await mains()).map((d) => d.domain);
  const [dkim, spf] = names.length ? await Promise.all(["dkims", "spfs"].map((k) => call(`validate_current_${k}`, { domain: names }))) : [[], []];
  // Without an answer from DNS, nobody knows what is missing.
  const unsigned = names.filter((_, i) => dkim[i].state !== "VALID" && !dkim[i].error);
  const unlisted = names.map((domain, i) => ({ domain, ...spf[i] })).filter((s) => s.state === "MISSING" && !s.error);
  const line = (name, all, run) => [name, all.length ? el("div", { class: "row" }, many("server.mail-records.without", all.length), button(t("server.mail-records.add"), run, { about: name })) : t("server.mail-records.complete")];
  const question = (name, all, run) => () => ask({
    title: t("server.mail-records.addtitle", { name }),
    text: many("server.mail-records.addtext", all.length),
    submit: t("server.mail-records.add"),
    run: async () => {
      const failed = (await run()).filter((r) => !r.status);
      say(failed.length ? `${many("server.mail-records.failed", failed.length)} ${failed[0].domain}: ${failed[0].msg}` : t("server.mail-records.added"), failed.length ? "bad" : "good");
      return () => Promise.all([everywhere.reload(), list.reload()]);
    },
  });
  return facts([
    line("DKIM", unsigned, question("DKIM", unsigned, () => call("enable_dkim", { domain: unsigned }))),
    line("SPF", unlisted, question("SPF", unlisted, () => call("install_spf_records", {
      domain: unlisted.map((s) => s.domain), record: unlisted.map((s) => `v=spf1 +a +mx +${s.expected} ~all`),
    }))),
  ]);
});

const list = mailRecords(server, mains);

/** Domains from before the standard was set have no record. Those that have one keep it. */
async function applyToAll() {
  const { record } = await call("get_default_dmarc_record");
  ask({
    title: t("server.mail-records.missingtitle"),
    text: t("server.mail-records.missingtext"),
    fields: [policyField(record), examples()],
    submit: t("server.mail-records.missing"),
    run: async ({ policy }) => {
      const names = (await mains()).map((d) => d.domain);
      const checks = names.length ? await server.check("validate_current_dmarcs", names) : [];
      const without = names.filter((_, i) => checks[i].state === "MISSING");
      const done = without.length ? await call("apply_dmarc", { domain: without, policy }) : [];
      const failed = done.filter((d) => !d.status);
      const text = many("server.mail-records.given", done.length - failed.length);
      if (failed.length) say(`${text} ${failed.map((d) => `${d.domain}: ${d.msg}`).join(" ")}`, "bad");
      else say(text);
      return list.reload;
    },
  });
}

show(
  section(t("server.mail-records.everywhere"), { about: t("server.mail-records.everywhereabout") }, everywhere),
  // Subdomains get records only on request, so without them they are not a problem.
  list,
  section(t("server.mail-records.standard"), { about: t("server.mail-records.standardabout"), actions: button(t("server.mail-records.missing"), applyToAll) }, standard),
);
