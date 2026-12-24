import { button, code, each, el, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { addressFields, dependent, mailDomains, mailHost, noServer, typed } from "../shared/mail.js";

const views = { forwarders: memory(), domains: memory() };
let domains, user;

const all = area(async () => {
  let host, account, whole;
  [host, domains, account, whole] = await Promise.all([
    mailHost(),
    mailDomains(),
    uapi("Variables/get_user_information", { name: ["user"] }),
    uapi("Email/list_domain_forwarders"),
  ]);
  user = account.user;
  const [forwarders, defaults] = await Promise.all([
    each(domains, (domain) => uapi("Email/list_forwarders", { domain })),
    uapi("Email/list_default_address", { user }),
  ]);
  const rest = defaults.map((d) => ({ ...d, whole: whole.find((w) => w.dest === d.domain)?.forward }));
  return [
    noServer(host),
    section(
      t("customer.forwarders.name"),
      { about: t("customer.forwarders.listabout") },
      table(
        {
          name: t("customer.forwarders.name"),
          rows: forwarders.flat(),
          empty: empty(t("customer.forwarders.none"), button(t("customer.forwarders.create"), create, { kind: "main" })),
          find: t("customer.forwarders.find"),
          create: button(t("customer.forwarders.create"), create, { kind: "main" }),
          columns: [
            { name: t("email.address"), value: (f) => f.dest, show: (f) => code(f.dest) },
            { name: t("customer.forwarders.to"), value: (f) => f.forward, show: (f) => destination(f.forward), wide: true },
          ],
          actions: (f) => [button(t("customer.forwarders.delete"), () => remove(f), { about: t("customer.forwarders.pair", f), kind: "danger" })],
        },
        views.forwarders,
      ),
    ),
    section(
      t("customer.forwarders.others"),
      { about: t("customer.forwarders.othersabout") },
      table(
        {
          name: t("customer.forwarders.others"),
          rows: rest,
          empty: empty(t("email.nodomains")),
          find: t("email.finddomain"),
          columns: [
            { name: t("email.domain"), value: (d) => d.domain, show: (d) => code(d.domain) },
            {
              name: t("customer.forwarders.to"),
              value: (d) => d.whole ?? d.defaultaddress,
              show: (d) => (d.whole ? t("customer.forwarders.same", { domain: d.whole }) : destination(d.defaultaddress)),
              wide: true,
            },
          ],
          actions: (d) => [
            button(t("customer.forwarders.change"), () => changeRest(d), { about: d.domain }),
            d.whole
              ? button(t("customer.forwarders.stop"), () => stop(d), { about: d.domain, kind: "danger" })
              : button(t("customer.forwarders.whole"), () => wholeDomain(d.domain), { about: d.domain }),
          ],
        },
        views.domains,
      ),
    ),
  ];
});

/** A destination as the server keeps it, in words where it is not an address. */
function destination(to) {
  if (to === ":blackhole:") return t("customer.forwarders.discarded");
  if (to.startsWith(":fail:")) return [t("customer.forwarders.refused"), " ", el("q", {}, to.slice(6).trim())];
  if (to.startsWith("|")) return [t("customer.forwarders.program"), " ", code(to.slice(1))];
  if (to === user) return t("customer.forwarders.mainbox");
  return code(to);
}

const field = {
  fwdemail: (hint) => ({ name: "fwdemail", label: t("customer.forwarders.to"), kind: "code", required: true, hint }),
  failmsgs: (value) => ({ name: "failmsgs", label: t("customer.forwarders.message"), most: 200, value: value || t("customer.forwarders.nobody") }),
  pipefwd: (value) => ({ name: "pipefwd", label: t("customer.forwarders.path"), kind: "code", required: true, value, hint: t("customer.forwarders.pathhint") }),
};

function create() {
  ask({
    title: t("customer.forwarders.create"),
    fields: [
      ...addressFields(domains, t("email.address")),
      ...dependent(
        {
          name: "fwdopt",
          label: t("customer.forwarders.what"),
          kind: "select",
          options: [
            ["fwd", t("customer.forwarders.forward")],
            ["fail", t("customer.forwarders.refuse")],
            ["blackhole", t("customer.forwarders.discard")],
            ["pipe", t("customer.forwarders.run")],
          ],
        },
        { fwd: [field.fwdemail(t("customer.forwarders.tohint"))], fail: [field.failmsgs("")], pipe: [field.pipefwd("")] },
      ),
    ],
    submit: t("customer.forwarders.create"),
    run: async (v) => {
      await uapi("Email/add_forwarder", { ...v, email: typed(v) });
      say(t("customer.forwarders.created", { address: typed(v) }));
      return all.reload;
    },
  });
}

function remove({ dest, forward }) {
  ask({
    title: t("customer.forwarders.deletetitle", { dest }),
    text: [t("customer.forwarders.deletetext"), el("p", {}, destination(forward))],
    submit: t("customer.forwarders.delete"),
    danger: true,
    run: async () => {
      await uapi("Email/delete_forwarder", { address: dest, forwarder: forward });
      say(t("customer.forwarders.deleted", { dest }));
      return all.reload;
    },
  });
}

/** What happens to mail for names that do not exist. */
function changeRest({ domain, defaultaddress: to, whole }) {
  const now = to.startsWith(":fail:") ? "fail" : to === ":blackhole:" ? "blackhole" : to.startsWith("|") ? "pipe" : to === user ? "system" : "fwd";
  ask({
    title: t("customer.forwarders.changetitle", { domain }),
    text: whole && t("customer.forwarders.unused", { domain: whole }),
    fields: dependent(
      {
        name: "fwdopt",
        label: t("customer.forwarders.what"),
        kind: "select",
        value: now,
        options: [
          ["fail", t("customer.forwarders.refuse")],
          ["blackhole", t("customer.forwarders.discard")],
          ["system", t("customer.forwarders.keep")],
          ["fwd", t("customer.forwarders.forward")],
          ["pipe", t("customer.forwarders.run")],
        ],
      },
      {
        fwd: [{ ...field.fwdemail(), kind: "email", value: now === "fwd" ? to : "" }],
        fail: [field.failmsgs(now === "fail" ? to.slice(6).trim() : "")],
        pipe: [field.pipefwd(now === "pipe" ? to.slice(1) : "")],
      },
    ),
    submit: t("customer.forwarders.save"),
    run: async (v) => {
      await uapi("Email/set_default_address", { ...v, domain });
      say(t("customer.forwarders.changed", { domain }));
      return all.reload;
    },
  });
}

function wholeDomain(domain) {
  ask({
    title: t("customer.forwarders.wholetitle", { domain }),
    text: t("customer.forwarders.wholetext"),
    fields: [{ name: "destdomain", label: t("email.domain"), kind: "code", required: true }],
    submit: t("customer.forwarders.whole"),
    run: async ({ destdomain }) => {
      await uapi("Email/add_domain_forwarder", { domain, destdomain });
      say(t("customer.forwarders.changed", { domain }));
      return all.reload;
    },
  });
}

function stop({ domain, whole }) {
  ask({
    title: t("customer.forwarders.stoptitle", { domain }),
    text: t("customer.forwarders.stoptext", { domain: whole }),
    submit: t("customer.forwarders.stop"),
    danger: true,
    run: async () => {
      await uapi("Email/delete_domain_forwarder", { domain });
      say(t("customer.forwarders.changed", { domain }));
      return all.reload;
    },
  });
}

show(all);
