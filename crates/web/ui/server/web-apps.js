import { badge, button, code, el, note, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const views = { apps: memory(), versions: memory(), trouble: memory({ sort: 2, down: true }) };
const states = {
  healthy: ["good", t("server.web-apps.healthy")],
  stopped: ["warn", t("server.web-apps.stopped")],
  pending: ["info", t("server.web-apps.pending")],
  recovering: ["warn", t("server.web-apps.recovering")],
  needs_attention: ["bad", t("server.web-apps.needsattention")],
  unreachable: ["bad", t("server.web-apps.unreachable")],
  unknown: ["info", t("server.web-apps.unknown")],
  unchecked: ["info", t("server.web-apps.unchecked")],
};

const apps = area(async () => {
  const { accounts } = (await whm("WebApp/list")).data;
  const rows = accounts.flatMap((a) => a.apps.map((app) => ({ ...app, user: a.user })));
  return section(
    t("server.web-apps.apps"),
    { about: t("server.web-apps.appsabout") },
    table(
      {
        name: t("server.web-apps.apps"),
        rows,
        empty: empty(t("server.web-apps.none")),
        find: t("server.web-apps.find"),
        columns: [
          { name: t("server.web-apps.account"), value: (a) => a.user, show: (a) => code(a.user) },
          { name: t("server.web-apps.app"), value: (a) => a.name, show: (a) => el("strong", {}, a.name) },
          { name: t("server.web-apps.address"), value: (a) => a.domain, show: (a) => code(a.domain), wide: true },
          { name: t("server.web-apps.version"), value: (a) => a.running_tag ?? "", show: versionOf },
          { name: t("server.web-apps.health"), value: (a) => states[a.state][1], show: (a) => badge(...states[a.state]) },
        ],
      },
      views.apps,
    ),
  );
});

const versionOf = (a) =>
  a.running_tag
    ? [code(a.running_tag), " ", ["disallowed", "unsupported"].includes(a.tag_status) && badge("warn", t("server.web-apps.old"))].filter(Boolean)
    : t("server.web-apps.files");

const versions = area(async () => {
  const node = (await whm("WebApp/get_runtime_versions")).data.nodejs;
  if (!node) return note("info", el("p", {}, t("server.web-apps.nonode"), " ", code("sh /usr/share/panelkeel/deploy/node.sh add 24")));
  const rows = Object.entries(node.tags).map(([tag, { allowed }]) => ({ tag, allowed: allowed === 1 }));
  const off = rows.filter((v) => !v.allowed).map((v) => v.tag);
  const change = async (params, text) => {
    try {
      await whm("WebApp/set_runtime_versions", { runtime: "nodejs", ...params }, { empty: true });
      say(text);
      await versions.reload();
    } catch (error) {
      say(error.message, "bad");
    }
  };
  // A list that would be empty is cleared with one empty value.
  const list = (all) => (all.length ? { disallowed: all } : { "disallowed-0": "" });
  return section(
    t("server.web-apps.versions"),
    { about: [t("server.web-apps.versionsabout"), " ", code("sh /usr/share/panelkeel/deploy/node.sh add 24")] },
    table(
      {
        name: t("server.web-apps.versions"),
        rows,
        columns: [
          { name: t("server.web-apps.version"), value: (v) => Number(v.tag), show: (v) => [code(v.tag), " ", v.tag === node.default_tag && badge("info", t("server.web-apps.default"))].filter(Boolean) },
          { name: t("server.web-apps.new"), value: (v) => Number(v.allowed), show: (v) => (v.allowed ? badge("good", t("server.web-apps.allowed")) : badge("warn", t("server.web-apps.notallowed"))) },
        ],
        actions: (v) => [
          v.allowed && v.tag !== node.default_tag && button(t("server.web-apps.makedefault"), () => change({ default: v.tag }, t("server.web-apps.madedefault", { version: v.tag })), { about: v.tag }),
          v.allowed
            ? button(t("server.web-apps.disallow"), () => change(list([...off, v.tag]), t("server.web-apps.disallowed", { version: v.tag })), { about: v.tag })
            : button(t("server.web-apps.allow"), () => change(list(off.filter((o) => o !== v.tag)), t("server.web-apps.nowallowed", { version: v.tag })), { about: v.tag }),
        ].filter(Boolean),
      },
      views.versions,
    ),
  );
});

const trouble = area(async () => {
  const { apps: all } = (await whm("WebApp/flapping_apps", { days: 7, limit: 100 })).data;
  return section(
    t("server.web-apps.trouble"),
    { about: t("server.web-apps.troubleabout") },
    table(
      {
        name: t("server.web-apps.trouble"),
        rows: all,
        empty: empty(t("server.web-apps.notrouble")),
        columns: [
          { name: t("server.web-apps.account"), value: (a) => a.user, show: (a) => code(a.user) },
          { name: t("server.web-apps.app"), value: (a) => a.app, show: (a) => el("strong", {}, a.app) },
          { name: t("server.web-apps.incidents"), value: (a) => a.incidents },
          { name: t("server.web-apps.lastseen"), value: (a) => a.last_seen, show: (a) => timeOf(a.last_seen) },
        ],
      },
      views.trouble,
    ),
  );
});

const checks = area(async () => {
  const s = (await whm("WebApp/get_health_settings")).data;
  const count = (name, label, min, max, hint) => ({ name, label, hint, kind: "number", min, max, required: true, value: s[name] });
  return section(
    t("server.web-apps.checks"),
    { about: t("server.web-apps.checksabout") },
    form({
      fields: [
        { name: "auto_recovery", label: t("server.web-apps.recovery"), kind: "checkbox", value: s.auto_recovery === 1, hint: t("server.web-apps.recoveryhint") },
        count("sweep_interval", t("server.web-apps.interval"), 300, 86400),
        count("cooldown", t("server.web-apps.cooldown"), 60, 86400),
        count("daily_cap", t("server.web-apps.cap"), 1, 1000),
        { name: "notify_admin", label: t("server.web-apps.notify"), kind: "checkbox", value: s.notify_admin === 1, hint: t("server.web-apps.notifyhint") },
        { name: "notify_target", label: t("server.web-apps.target"), kind: "code", required: true, value: s.notify_target, hint: t("server.web-apps.targethint") },
      ],
      submit: t("server.web-apps.save"),
      run: async (values) => {
        await whm("WebApp/set_health_settings", { ...values, auto_recovery: Number(values.auto_recovery), notify_admin: Number(values.notify_admin) });
        say(t("server.web-apps.saved"));
        await checks.reload();
      },
    }),
  );
});

show(apps, trouble, versions, checks);
