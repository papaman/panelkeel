// The records that say who may send mail for a domain, for customers and administrators.
// `server` has `check(function, domains)` and `apply(function, values)`, which return the lines of the answer.
import { badge, button, code, el, facts, note, t } from "../kit/dom.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { area, empty } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

/** The words for a state. Those that are not listed are wrong. */
const STATES = {
  VALID: ["good", t("email.records.valid")],
  MISSING: ["bad", t("email.records.missing")],
  NOPUB: ["bad", t("email.records.nokey")],
  ERROR: ["warn", t("email.records.unknown")],
  DNS_ERROR: ["warn", t("email.records.unknown")],
  DKIM_SPF_ERROR: ["warn", t("email.records.depends")],
  DKIM_ERROR: ["warn", t("email.records.depends")],
  SPF_ERROR: ["warn", t("email.records.depends")],
  MISSING_PTR: ["bad", t("email.records.missing")],
  IP_IS_PRIVATE: ["info", t("email.records.private")],
};
const stateOf = (check) => STATES[check.state] ?? ["bad", t("email.records.wrong")];
const shown = (check) => badge(...stateOf(check));
const KINDS = ["dkims", "spfs", "dmarcs"];
const POLICIES = [["none", t("email.records.none")], ["quarantine", t("email.records.quarantine")], ["reject", t("email.records.reject")]];

export const policyField = (value) => ({ name: "policy", label: t("email.records.policy"), kind: "code", required: true, most: 2000, value, hint: t("email.records.policyhint") });

/** Asks for all domains together, because each question to the server is a request of its own. */
async function checks(server, domains) {
  if (!domains.length) return [];
  const [dkim, spf, dmarc] = await Promise.all(KINDS.map((k) => server.check(`validate_current_${k}`, domains)));
  return domains.map((domain, i) => ({ domain, dkim: dkim[i], spf: spf[i], dmarc: dmarc[i] }));
}

/** `load` returns [{ domain, user }], `user` only where there are several accounts. */
export function mailRecords(server, load, { note: above } = {}) {
  const view = memory({ inAddress: true });
  const list = area(async () => {
    const wanted = await load();
    const rows = (await checks(server, wanted.map((d) => d.domain))).map((r, i) => ({ ...wanted[i], ...r }));
    const wrong = (r) => [r.dkim, r.spf, r.dmarc].some((c) => c.state !== "VALID");
    const column = (name, kind) => ({ name, value: (r) => stateOf(r[kind])[1], show: (r) => shown(r[kind]) });
    return [
      above && (await above()),
      table(
        {
          name: t("email.records.list"),
          rows,
          empty: empty(t("email.nodomains")),
          find: t("email.finddomain"),
          filter: {
            label: t("email.records.show"),
            options: [["", t("email.records.all")], ["wrong", t("email.records.problems")]],
            test: wrong,
          },
          columns: [
            { name: t("email.domain"), value: (r) => r.domain, show: (r) => code(r.domain) },
            wanted.some((d) => d.user) && { name: t("frame.user"), value: (r) => r.user, show: (r) => code(r.user) },
            column("DKIM", "dkim"),
            column("SPF", "spf"),
            column("DMARC", "dmarc"),
          ].filter(Boolean),
          actions: (r) => [button(t("email.records.open"), () => details(server, r.domain, list), { about: r.domain })],
        },
        view,
      ),
    ];
  });
  return list;
}

function details(server, domain, list) {
  /** One change. The answer has a line for the domain, which says whether it worked. */
  const apply = async (name, values = {}) => {
    const [row] = await server.apply(name, { ...values, domain });
    if (!row?.status) throw new Error(row?.msg ?? t("kit.unknown"));
    await Promise.all([inside.reload(), list.reload()]);
  };
  const direct = (name) => async () => {
    try {
      await apply(name);
    } catch (error) {
      failed.replaceChildren(note("bad", el("p", { role: "alert" }, error.message)));
    }
  };
  const question = (title, text, fields, submit, run) => () => ask({ title: t(title, { domain }), text: t(text), fields, submit: t(submit), run });
  const failed = el("div");
  const part = (name, about, check, records, ...actions) =>
    el(
      "section",
      { "aria-label": name },
      el("div", { class: "head" }, el("h3", {}, name), shown(check)),
      el("p", { class: "about" }, about),
      check.error && note("warn", check.error),
      facts([[t("email.records.now"), records.length ? el("ul", { class: "plain" }, records.map((r) => el("li", {}, code(r.current), r.reason && el("p", { class: "hint" }, r.reason)))) : t("email.records.absent")]]),
      el("div", { class: "row" }, actions),
    );

  const inside = area(async () => {
    const [{ dkim, spf, dmarc }] = await checks(server, [domain]);
    failed.replaceChildren();
    const unknown = Boolean(dkim.error);
    const mechanism = spf.expected;
    const one = spf.records.length === 1 ? spf.records[0].current : "";
    // The rest of an existing record names other senders, which must stay.
    const wanted = !one ? `v=spf1 +a +mx +${mechanism} ~all` : one.includes(mechanism) ? one : one.replace(/^v=spf1/i, `$& +${mechanism}`);
    return [
      part(
        "DKIM",
        t("email.records.dkimabout"),
        dkim,
        dkim.records,
        !unknown && dkim.state !== "VALID" && button(t("email.records.repair"), direct("enable_dkim"), { about: "DKIM" }),
        !unknown && dkim.records.length > 0 && button(t("email.records.turnoff"), question("email.records.offtitle", "email.records.offtext", [], "email.records.turnoff", () => apply("disable_dkim")), { about: "DKIM" }),
      ),
      part(
        "SPF",
        t("email.records.spfabout"),
        spf,
        spf.records,
        !unknown &&
          button(
            t("email.records.change"),
            question(
              "email.records.spftitle",
              "email.records.spftext",
              [{ name: "record", label: t("email.records.record"), kind: "code", required: true, value: wanted, most: 2000 }],
              "email.records.publish",
              ({ record }) => apply("install_spf_records", { record }),
            ),
            { about: "SPF" },
          ),
      ),
      part(
        "DMARC",
        t("email.records.dmarcabout"),
        dmarc,
        dmarc.record ? [{ current: dmarc.record }] : [],
        !unknown &&
          button(
            t("email.records.change"),
            question("email.records.dmarctitle", "email.records.dmarctext", [policyField(dmarc.record || dmarc.suggested), examples()], "email.records.publish", ({ policy }) => apply("apply_dmarc", { policy })),
            { about: "DMARC" },
          ),
        !unknown && dmarc.record && button(t("email.records.remove"), question("email.records.removetitle", "email.records.removetext", [], "email.records.remove", () => apply("remove_dmarc")), { about: "DMARC" }),
      ),
    ];
  });
  // Apart from the others, because it asks name servers far away.
  const pointers = area(async () => {
    const senders = await server.check("validate_current_ptrs", [domain]);
    return senders.map((s) =>
      part(
        s.ip_version === 4 ? "PTR" : "PTR (IPv6)",
        t("email.records.ptrabout", { address: s.ip_address }),
        s,
        s.ptr_records.map((r) => ({ current: r.domain, reason: r.state !== "VALID" && t("email.records.ptrelsewhere", { address: s.ip_address }) })),
      ),
    );
  });
  showDialog({ title: t("email.records.title", { domain }), content: [failed, inside, pointers] });
}

export const examples = () => el("ul", { class: "plain hint" }, POLICIES.map(([p, text]) => el("li", {}, code(`v=DMARC1; p=${p};`), ` ${text}`)));
