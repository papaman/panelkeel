import { badge, button, code, dateOf, el, facts, may, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask, askTyped, show as showDialog } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { kindName, kinds, pemTexts, state, subject, subjectFields, until } from "../shared/certificates.js";

const views = { key: memory(), csr: memory(), crt: memory() };

/** The same key makes a key, a request and a certificate belong together. */
const same = (a, b) => (a.modulus ? a.modulus === b.modulus : Boolean(a.ecdsa_public) && a.ecdsa_public === b.ecdsa_public);

function kindOf(item) {
  if (item.key_algorithm === "rsaEncryption") return `RSA${item.modulus_length ? `, ${item.modulus_length} bit` : ""}`;
  return kindName(`ecdsa-${item.ecdsa_curve_name}`);
}

const list = (domains) => el("ul", { class: "plain" }, domains.map((d) => el("li", {}, code(d))));

const everything = area(async () => {
  const [keys, requests, certificates, domains] = await Promise.all([
    uapi("SSL/list_keys"),
    uapi("SSL/list_csrs"),
    uapi("SSL/list_certs"),
    uapi("DomainInfo/domains_data", { format: "list" }),
  ]);
  const sites = (c) => domains.map((d) => d.domain).filter((d) => covers(c, d));
  const uses = (key) => [...new Set([...requests, ...certificates].filter((x) => same(key, x)).flatMap((x) => x.domains))];
  const name = { name: t("certificates.name"), value: (x) => x.friendly_name, wide: true };
  const created = { name: t("customer.stored-certificates.created"), value: (x) => x.created, show: (x) => dateOf(x.created) };
  const names = { name: t("certificates.covers"), value: (x) => x.domains.join(" "), show: (x) => list(x.domains) };
  const common = (type, x) => [
    button(t("customer.stored-certificates.show"), () => look(type, x), { about: x.friendly_name }),
    button(t("customer.stored-certificates.rename"), () => rename(type, x), { about: x.friendly_name }),
    button(t("customer.stored-certificates.delete"), () => remove(type, x), { about: x.friendly_name, kind: "danger" }),
  ];
  return [
    section(
      t("customer.stored-certificates.keys"),
      {
        about: t("customer.stored-certificates.keysabout"),
        actions: [button(t("customer.stored-certificates.bringkey"), () => bring("key")), button(t("customer.stored-certificates.makekey"), makeKey, { kind: "main" })],
      },
      table(
        {
          name: t("customer.stored-certificates.keys"),
          rows: keys,
          empty: empty(t("customer.stored-certificates.nokeys")),
          find: t("customer.stored-certificates.find"),
          columns: [
            name,
            { name: t("customer.stored-certificates.kind"), value: kindOf },
            { name: t("customer.stored-certificates.uses"), value: (k) => uses(k).join(" "), show: (k) => (uses(k).length ? list(uses(k)) : t("customer.stored-certificates.unused")) },
            created,
          ],
          actions: (k) => [
            button(t("customer.stored-certificates.request"), () => request(k), { about: k.friendly_name }),
            ...common("key", k),
          ],
        },
        views.key,
      ),
    ),
    section(
      t("customer.stored-certificates.requests"),
      { about: t("customer.stored-certificates.requestsabout") },
      table(
        {
          name: t("customer.stored-certificates.requests"),
          rows: requests,
          empty: empty(t("customer.stored-certificates.norequests")),
          find: t("customer.stored-certificates.find"),
          columns: [name, names, created],
          actions: (r) => common("csr", r),
        },
        views.csr,
      ),
    ),
    section(
      t("customer.stored-certificates.certificates"),
      { about: t("customer.stored-certificates.certificatesabout"), actions: [
          keys.length > 0 && button(t("customer.stored-certificates.selfsign"), () => selfSign(keys)),
          button(t("customer.stored-certificates.bringcrt"), () => bring("crt")),
        ] },
      table(
        {
          name: t("customer.stored-certificates.certificates"),
          rows: certificates,
          empty: empty(t("customer.stored-certificates.nocertificates")),
          find: t("customer.stored-certificates.find"),
          columns: [
            name,
            names,
            { name: t("certificates.until"), value: (c) => c.not_after, show: until },
            {
              name: t("certificates.state"),
              value: (c) => `${state(c).textContent} ${c.domain_is_configured ? t("certificates.inuse") : ""}`,
              show: (c) => el("div", { class: "row" }, state(c), c.domain_is_configured ? badge("info", t("certificates.inuse")) : null),
            },
          ],
          actions: (c) => [
            // Without its key a certificate is of no use to a website.
            may("sslinstall") && sites(c).length > 0 && keys.some((k) => same(k, c)) && button(t("customer.stored-certificates.use"), () => use(c, sites(c)), { about: c.friendly_name }),
            ...common("crt", c),
          ].filter(Boolean),
        },
        views.crt,
      ),
    ),
  ];
});

function makeKey() {
  ask({
    title: t("customer.stored-certificates.makekey"),
    fields: [
      { name: "keytype", label: t("customer.stored-certificates.kind"), kind: "select", options: [["default", t("customer.stored-certificates.usual")], ...kinds], value: "default" },
      called(),
    ],
    submit: t("customer.stored-certificates.makekey"),
    run: async ({ keytype, friendly_name }) => {
      const made = await uapi("SSL/generate_key", { keytype, ...(friendly_name && { friendly_name }) });
      say(t("customer.stored-certificates.keymade", { name: made.friendly_name }));
      return everything.reload;
    },
  });
}

function bring(type) {
  const key = type === "key";
  const example = key ? "-----BEGIN PRIVATE KEY-----" : "-----BEGIN CERTIFICATE-----";
  ask({
    title: t(key ? "customer.stored-certificates.bringkey" : "customer.stored-certificates.bringcrt"),
    text: t(key ? "customer.stored-certificates.bringkeytext" : "customer.stored-certificates.bringcrttext"),
    fields: [
      { name: "text", label: t(key ? "certificates.install.key" : "certificates.install.certificate"), kind: "textarea", required: true, example },
      called(),
    ],
    submit: t("customer.stored-certificates.keep"),
    run: async ({ text, friendly_name }) => {
      const name = friendly_name && { friendly_name };
      const [kept] = key ? await uapi("SSL/upload_key", { key: text, ...name }) : await uapi("SSL/upload_cert", { crt: text, ...name });
      say(t("customer.stored-certificates.kept", { name: kept.friendly_name }));
      return everything.reload;
    },
  });
}

const called = () => ({ name: "friendly_name", label: t("certificates.name"), hint: t("customer.stored-certificates.namehint") });

function request(key) {
  ask({
    title: t("customer.stored-certificates.request"),
    text: t("customer.stored-certificates.requesttext"),
    fields: [...subjectFields({ all: true }), called()],
    submit: t("customer.stored-certificates.makerequest"),
    run: async (v) => {
      const made = await uapi("SSL/generate_csr", { key_id: key.id, ...subject(v) });
      say(t("customer.stored-certificates.kept", { name: made.friendly_name }));
      return async () => {
        await everything.reload();
        // The next step is to send it to an authority.
        showDialog({
          title: made.friendly_name,
          content: [el("p", {}, t("customer.stored-certificates.send")), pemTexts([[t("customer.stored-certificates.requesttitle"), made.text]])],
        });
      };
    },
  });
}

function selfSign(keys) {
  ask({
    title: t("customer.stored-certificates.selfsign"),
    text: t("customer.stored-certificates.selfsigntext"),
    fields: [
      { name: "key_id", label: t("certificates.install.key"), kind: "select", options: keys.map((k) => [k.id, k.friendly_name]), required: true },
      ...subjectFields({ all: true }),
      called(),
    ],
    submit: t("customer.stored-certificates.sign"),
    run: async (v) => {
      const made = await uapi("SSL/generate_cert", subject(v));
      say(t("customer.stored-certificates.kept", { name: made.friendly_name }));
      return everything.reload;
    },
  });
}

async function look(type, { id, friendly_name }) {
  try {
    let content;
    if (type === "key") {
      const { details, text } = await uapi("SSL/show_key", { id });
      content = [pemTexts([[t("certificates.install.key"), details.key, t("customer.stored-certificates.secret")]]), more(text)];
    } else if (type === "csr") {
      const { csr, details, text } = await uapi("SSL/show_csr", { id });
      content = [owner(details), pemTexts([[t("customer.stored-certificates.requesttitle"), csr]]), more(text)];
    } else {
      const { cert, details, text } = await uapi("SSL/show_cert", { id });
      content = [
        facts([
          [t("certificates.issuer"), details.is_self_signed ? t("certificates.server") : details.issuer.organizationName || details.issuer.commonName || t("certificates.unknown")],
          [t("certificates.until"), until(details)],
        ]),
        owner({ ...details.subject, domains: details.domains }),
        pemTexts([[t("certificates.install.certificate"), cert]]),
        more(text),
      ];
    }
    showDialog({ title: friendly_name, content });
  } catch (error) {
    say(error.message, "bad");
  }
}

const more = (text) => el("details", {}, el("summary", {}, t("customer.stored-certificates.details")), el("pre", { tabindex: "0", "aria-label": t("customer.stored-certificates.details") }, text));

function owner(d) {
  const place = [d.localityName, d.stateOrProvinceName, d.countryName].filter(Boolean).join(", ");
  return facts([
    [t("certificates.covers"), list(d.domains)],
    d.organizationName && [t("certificates.subject.organization"), d.organizationName],
    place && [t("customer.stored-certificates.place"), place],
  ]);
}

function rename(type, { id, friendly_name }) {
  ask({
    title: t("customer.stored-certificates.renametitle", { name: friendly_name }),
    fields: [{ name: "new_friendly_name", label: t("customer.stored-certificates.newname"), required: true, value: friendly_name }],
    submit: t("customer.stored-certificates.rename"),
    run: async (v) => {
      const call = { key: "set_key_friendly_name", csr: "set_csr_friendly_name", crt: "set_cert_friendly_name" }[type];
      await uapi(`SSL/${call}`, { id, friendly_name, ...v });
      say(t("customer.stored-certificates.kept", { name: v.new_friendly_name }));
      return everything.reload;
    },
  });
}

function remove(type, { id, friendly_name }) {
  askTyped({
    title: t("customer.stored-certificates.deletetitle"),
    text: t({ key: "customer.stored-certificates.deletekey", csr: "customer.stored-certificates.deletecsr", crt: "customer.stored-certificates.deletecrt" }[type]),
    word: friendly_name,
    submit: t("customer.stored-certificates.delete"),
    run: async () => {
      await uapi(`SSL/${{ key: "delete_key", csr: "delete_csr", crt: "delete_cert" }[type]}`, { id });
      say(t("customer.stored-certificates.deleted", { name: friendly_name }));
      return everything.reload;
    },
  });
}

const covers = (certificate, domain) =>
  certificate.domains.some((c) => c === domain || (c.startsWith("*.") && domain.slice(domain.indexOf(".") + 1) === c.slice(2)));

function use(certificate, sites) {
  ask({
    title: t("customer.stored-certificates.use"),
    text: t("customer.stored-certificates.usetext"),
    fields: [{ name: "domain", label: t("certificates.site"), kind: "select", options: sites, required: true }],
    submit: t("certificates.install.go"),
    run: async ({ domain }) => {
      const { cert } = await uapi("SSL/show_cert", { id: certificate.id });
      const { crt, key, cab } = await uapi("SSL/fetch_key_and_cabundle_for_certificate", { certificate: cert });
      const done = await uapi("SSL/install_ssl", { domain, cert: crt, key, cabundle: cab });
      say(done.message);
      return everything.reload;
    },
  });
}

const kind = area(async () => {
  const { type, system } = await uapi("PanelKeelCertificates/get_key_type");
  return section(
    t("customer.stored-certificates.newkeys"),
    { about: t("customer.stored-certificates.newkeysabout") },
    form({
      fields: [{ name: "type", label: t("customer.stored-certificates.kind"), kind: "select", options: [["system", t("customer.stored-certificates.server", { kind: kindName(system) })], ...kinds], value: type }],
      submit: t("customer.stored-certificates.save"),
      run: async (v) => {
        await uapi("SSL/set_default_key_type", v);
        say(t("customer.stored-certificates.saved"));
        await kind.reload();
      },
    }),
  );
});

show(everything, kind);
