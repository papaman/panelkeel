// The guide after the installation. The one-time link of the installer leads
// here, and the menu keeps it for later changes. Each step stands alone: add,
// remove or move a line of STEPS, and nothing else has to know. If the server
// ever gets a second kind of use, such as one person's own sites, that choice
// is a step here as well.
import { badge, el, link, note, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, main, say, section, show } from "../kit/screen.js";
import { issuer, problemList, state } from "../shared/certificates.js";

const NAMES = ["nameserver", "nameserver2"];
const ADDRESS = "\\d{1,3}(\\.\\d{1,3}){3}";

const hostname = async () => (await whm("gethostname")).data.hostname;

function password() {
  return form({
    fields: [{ name: "password", label: t("kit.newpassword"), kind: "newpassword", required: true, least: 12, hint: t("server.setup.password.hint") }],
    submit: t("server.setup.password.save"),
    run: async (v) => {
      say((await whm("passwd", { user: main.dataset.user, password: v.password })).reason);
      await steps.password.reload();
    },
  });
}

async function name() {
  return form({
    fields: [{ name: "hostname", label: t("server.setup.hostname.label"), kind: "code", value: await hostname(), required: true, hint: t("server.setup.hostname.hint") }],
    submit: t("server.setup.hostname.save"),
    run: async (v) => {
      say((await whm("sethostname", v)).reason);
      await Promise.all([steps.hostname.reload(), steps.certificates.reload()]);
    },
  });
}

async function names() {
  const [now, addresses] = await Promise.all([whm("get_nameserver_config"), whm("panelkeel_addresses")]);
  // A server without any address of its own cannot say what the internet sees.
  const { ip, public_ip: own } = addresses.data.ip.find((a) => a.main) ?? {};
  return form({
    fields: [
      { name: "address", label: t("server.setup.names.address"), kind: "code", value: own, pattern: ADDRESS, required: true, hint: t("server.setup.names.addresshint") },
      ...NAMES.map((field, i) => ({
        name: field,
        label: t("server.name-servers.number", { number: i + 1 }),
        kind: "code",
        value: now.data.nameservers[i],
        required: true,
        hint: i ? undefined : t("server.setup.names.hint"),
      })),
    ],
    submit: t("server.setup.names.save"),
    run: async (v) => {
      if (ip && v.address !== own) await whm("nat_set_public_ip", { local_ip: ip, public_ip: v.address });
      const servers = Object.fromEntries(NAMES.map((field) => [field, v[field]]));
      say((await whm("update_nameservers_config", servers)).reason);
      await steps.names.reload();
    },
  });
}

async function certificates() {
  const host = await hostname();
  // No authority knows a name without a domain.
  const complete = host.includes(".");
  const [providers, services, problems] = await Promise.all([
    whm("get_autossl_providers"),
    whm("fetch_service_ssl_components"),
    complete && whm("get_autossl_problems_for_domain", { domain: host }),
  ]);
  const provider = providers.data.payload[0];
  const own = services.data.services.find((s) => s.service === "cpanel")?.certificate_info;
  const met = problems ? problems.data.problems_by_domain : [];
  const address = `https://${host}:${location.port || 443}/`;
  const now = own && el("p", {}, t("server.setup.certificates.now", { issuer: issuer(own) }), " ", state(own));
  if (provider.enabled) {
    return [
      now,
      complete
        ? note("info", el("p", {}, t("server.setup.certificates.running", { name: provider.display_name }), " ", link(address, address)))
        : note("warn", el("p", {}, t("server.setup.certificates.unnamed", { name: provider.display_name }))),
      met.length > 0 && problemList(met),
      form({
        fields: [],
        submit: t("server.setup.certificates.check"),
        run: async () => {
          say((await whm("start_autossl_check_for_all_users")).reason);
          await steps.certificates.reload();
        },
      }),
    ];
  }
  return [
    now,
    el("p", {}, t("server.setup.certificates.terms", { name: provider.display_name }), " ", link(provider.x_terms_of_service, provider.x_terms_of_service)),
    form({
      fields: [{ name: "accepted", label: t("server.setup.certificates.accept", { name: provider.display_name }), kind: "checkbox", required: true }],
      submit: t("server.setup.certificates.start"),
      run: async () => {
        say((await whm("set_autossl_provider", { provider: provider.module_name, x_terms_of_service_accepted: provider.x_terms_of_service })).reason);
        // The program reports within seconds that it works.
        setTimeout(() => steps.certificates.reload(), 3000);
      },
    }),
  ];
}

async function account() {
  const count = (await whm("listaccts", { want: "user" })).data.acct.length;
  return [
    count > 0 && el("p", {}, badge("good", t("server.setup.account.done"))),
    el("p", {}, link(t("server.packages.name"), screenAt("packages")), " · ", link(t("server.create-account.name"), screenAt("create-account"))),
  ];
}

/** A name, what makes the content, and the texts above it. */
const STEPS = [
  ["password", password, "server.setup.password.title", "server.setup.password.text"],
  ["hostname", name, "server.setup.hostname.title", "server.setup.hostname.text"],
  ["names", names, "server.setup.names.title", "server.setup.names.text"],
  ["certificates", certificates, "server.setup.certificates.title", "server.setup.certificates.text"],
  ["account", account, "server.setup.account.title", "server.setup.account.text"],
];

const steps = Object.fromEntries(STEPS.map(([key, load]) => [key, area(async () => load())]));

show(
  STEPS.map(([key, , title, text], i) =>
    section(t("server.setup.step", { number: i + 1, title: t(title) }), { about: t(text) }, steps[key]),
  ),
);
