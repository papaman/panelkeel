import { button, code, el, link, note, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { installFields, issuer, state, until } from "../shared/certificates.js";

/** Exim and Dovecot share one certificate, so mail is one row. */
const services = {
  cpanel: [t("server.service-certificates.panel"), t("server.service-certificates.panelnote")],
  dovecot: [t("server.service-certificates.mail"), t("server.service-certificates.mailnote")],
  ftp: [t("server.service-certificates.ftp"), t("server.service-certificates.ftpnote")],
};

const automatic = area(async () => {
  const running = (await whm("get_autossl_providers")).data.payload.find((p) => p.enabled);
  return note(
    "info",
    el(
      "p",
      {},
      running ? t("server.service-certificates.running", { name: running.display_name }) : t("server.service-certificates.off"),
      " ",
      link(t("server.setup.name"), screenAt("setup")),
    ),
  );
});

const view = memory({ sort: 0 });
const list = area(async () => {
  const rows = (await whm("fetch_service_ssl_components")).data.services.filter((s) => services[s.service]);
  const info = (s) => s.certificate_info;
  const name = (s) => services[s.service][0];
  return section(
    t("server.service-certificates.list"),
    {},
    table(
      {
        name: t("server.service-certificates.list"),
        rows,
        empty: empty(t("server.service-certificates.none")),
        columns: [
          { name: t("server.service-certificates.service"), value: name },
          { name: t("certificates.subject.domains"), value: (s) => info(s).domains.join(" "), show: (s) => info(s).domains.map((d) => el("div", {}, code(d))) },
          { name: t("certificates.issuer"), value: (s) => issuer(info(s)) },
          { name: t("certificates.until"), value: (s) => info(s).not_after, show: (s) => until(info(s)) },
          { name: t("certificates.state"), value: (s) => state(info(s)).textContent, show: (s) => state(info(s)) },
        ],
        actions: (s) => [
          button(t("server.service-certificates.install"), () => install(s.service), { about: name(s) }),
          button(t("server.service-certificates.reset"), () => reset(s.service), { about: name(s) }),
        ],
      },
      view,
    ),
  );
});

function install(service) {
  const [name, about] = services[service];
  ask({
    title: t("server.service-certificates.installtitle", { name }),
    text: [t("certificates.install.text"), " ", about],
    // The service is known, so the choice of a website is left out.
    fields: installFields([]).filter((f) => f.name !== "domain"),
    submit: t("certificates.install.go"),
    run: async (v) => {
      say((await whm("install_service_ssl_certificate", { service, crt: v.certificate, key: v.key, cabundle: v.chain })).reason);
      return list.reload;
    },
  });
}

function reset(service) {
  const [name, about] = services[service];
  ask({
    title: t("server.service-certificates.resettitle", { name }),
    text: [t("server.service-certificates.resettext"), " ", about],
    submit: t("server.service-certificates.reset"),
    danger: true,
    run: async () => {
      say((await whm("reset_service_ssl_certificate", { service })).reason);
      return list.reload;
    },
  });
}

show(automatic, list);
