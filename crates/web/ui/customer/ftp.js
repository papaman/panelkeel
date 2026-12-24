import { button, bytes, code, el, facts, limit, link, megabytes, note, t } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
let domains = [];

const everything = area(async () => {
  const [accounts, server, { port }, names, sessions] = await Promise.all([
    uapi("Ftp/list_ftp_with_disk"),
    uapi("Ftp/get_ftp_daemon_info"),
    uapi("Ftp/get_port"),
    uapi("DomainInfo/list_domains"),
    uapi("Ftp/list_sessions"),
  ]);
  domains = [names.main_domain, ...names.addon_domains, ...names.parked_domains, ...names.sub_domains];
  const own = accounts.find((a) => a.accttype === "main");
  const others = accounts.filter((a) => a.accttype === "sub");
  return [
    !server.enabled && note("warn", t("customer.ftp.stopped")),
    section(
      t("customer.ftp.accounts"),
      { about: t("customer.ftp.accountsabout"), actions: button(t("customer.ftp.add"), () => add(), { kind: "main" }) },
      table(
        {
          name: t("customer.ftp.accounts"),
          rows: others,
          empty: empty(t("customer.ftp.none")),
          find: t("customer.ftp.find"),
          columns: [
            { name: t("customer.ftp.login"), value: (a) => a.serverlogin, show: (a) => code(a.serverlogin), wide: true },
            { name: t("customer.ftp.folder"), value: (a) => a.reldir, show: (a) => (a.reldir ? code(a.reldir) : t("customer.ftp.home")) },
            { name: t("customer.ftp.used"), value: (a) => Number(a.diskused), show: (a) => bytes(Number(a.diskused) * 1048576), number: true },
            { name: t("customer.ftp.limit"), value: (a) => Number(a._diskquota), show: (a) => limit(a.diskquota, megabytes), number: true },
          ],
          actions: (a) => [
            button(t("customer.ftp.change"), () => change(a), { about: a.serverlogin }),
            button(t("customer.ftp.newpassword"), () => password(a), { about: a.serverlogin }),
            button(t("customer.ftp.delete"), () => remove(a), { about: a.serverlogin, kind: "danger" }),
          ],
        },
        view,
      ),
    ),
    section(
      t("customer.ftp.connect"),
      { about: t("customer.ftp.connectabout") },
      facts([
        [t("customer.ftp.server"), code(location.hostname)],
        [t("customer.ftp.port"), code(String(port))],
        [t("customer.ftp.encryption"), t("customer.ftp.tls")],
        [t("customer.ftp.main"), code(own.serverlogin)],
      ]),
      el("p", { class: "hint" }, t("customer.ftp.mainhint")),
    ),
    section(
      t("customer.ftp.sessions"),
      { about: t("customer.ftp.sessionsabout", { n: sessions.length }), actions: link(t("customer.ftp.see"), screenAt("ftp-connections")) },
    ),
  ];
});

const place = (value) => ({ name: "homedir", label: t("customer.ftp.folder"), kind: "code", required: true, value, hint: t("customer.ftp.folderhint") });
const most = (value) => ({ name: "quota", label: t("customer.ftp.limitfield"), kind: "number", min: 1, value });
/** Names the login completely, because the same name can exist on several domains. */
const at = (a) => ({ user: a.serverlogin });

function add() {
  ask({
    title: t("customer.ftp.add"),
    fields: [
      { name: "user", label: t("customer.ftp.user"), kind: "code", required: true },
      { name: "domain", label: t("customer.ftp.domain"), kind: "select", options: domains, hint: t("customer.ftp.domainhint") },
      { name: "pass", label: t("kit.password"), kind: "newpassword", required: true },
      place("public_html"),
      most(),
    ],
    submit: t("customer.ftp.add"),
    run: async (v) => {
      await uapi("Ftp/add_ftp", { ...v, quota: v.quota || 0, disallowdot: 0 });
      say(t("customer.ftp.added", { login: `${v.user}@${v.domain}` }));
      return everything.reload;
    },
  });
}

function change(a) {
  const now = a.diskquota === "unlimited" ? "" : String(Number(a.diskquota));
  ask({
    title: t("customer.ftp.changetitle", { login: a.serverlogin }),
    fields: [place(a.reldir || "/"), most(now)],
    submit: t("customer.ftp.save"),
    run: async (v) => {
      await uapi("Ftp/set_homedir", { ...at(a), homedir: v.homedir });
      await uapi("Ftp/set_quota", { ...at(a), quota: v.quota || 0 });
      say(t("customer.ftp.saved", { login: a.serverlogin }));
      return everything.reload;
    },
  });
}

function password(a) {
  ask({
    title: t("customer.ftp.passwordtitle", { login: a.serverlogin }),
    fields: [{ name: "pass", label: t("kit.password"), kind: "newpassword", required: true }],
    submit: t("customer.ftp.save"),
    run: async (v) => {
      await uapi("Ftp/passwd", { ...at(a), ...v });
      say(t("customer.ftp.saved", { login: a.serverlogin }));
      return everything.reload;
    },
  });
}

function remove(a) {
  ask({
    title: t("customer.ftp.deletetitle", { login: a.serverlogin }),
    text: t("customer.ftp.deletetext"),
    submit: t("customer.ftp.delete"),
    danger: true,
    run: async () => {
      await uapi("Ftp/delete_ftp", { ...at(a), destroy: 0 });
      say(t("customer.ftp.deleted", { login: a.serverlogin }));
      return everything.reload;
    },
  });
}

show(everything);
