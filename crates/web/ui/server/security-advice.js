import { badge, button, el, link, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { area, section, show } from "../kit/screen.js";

/** The worst first. */
const levels = [["ADVISE_BAD", "bad"], ["ADVISE_WARN", "warn"], ["ADVISE_INFO", "info"], ["ADVISE_GOOD", "good"]];
/** Where the setting is. */
const places = {
  SSH_password_sign_in: "server-protection",
  Guard_on: "login-protection",
  Root_two_factor: "two-factor",
  Root_addresses: "server-protection",
  Minimum_strength: "password-strength",
  ModSecurity_on: "modsecurity",
  ClamAV_running: "viruses",
  ClamAV_signatures: "viruses",
  ClamAV_not_installed: "viruses",
  Full_shells: "accounts",
  Shell_limits: "server-protection",
  Compilers: "server-protection",
  Restart_needed: "health",
};

const advice = area(async () => {
  const all = (await whm("fetch_security_advice")).data.payload;
  return levels.map(([type, kind]) => {
    const rows = all.filter((a) => a.advice.type === type);
    return rows.length > 0 && section(
      t(`server.security-advice.levels.${kind}`),
      kind === levels[0][1] ? { actions: button(t("server.security-advice.again"), () => advice.reload()) } : {},
      el("ul", { class: "advice" }, rows.map(({ advice: a }) =>
        el("li", {},
          el("p", {}, badge(kind, t(`server.security-advice.levels.${kind}word`)), " ", el("strong", {}, a.summary)),
          a.suggestion && el("p", {}, a.suggestion, " ", places[a.key] && link(t("server.security-advice.open"), screenAt(places[a.key]), a.summary))))),
    );
  });
});

show(advice);
