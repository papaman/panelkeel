import { badge, button, code, el, facts, note, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

/** The administrator's own rules. The other files belong to a set of rules. */
const OWN = "modsec2.user.conf";
const views = { log: memory({ sort: 0, down: true }), files: memory(), rules: memory() };
let files = [];

const last = (path) => path.split("/").pop();
/** The log names the file on the disk, the API its own name for it. */
const configOf = (hit) => files.find((f) => last(f.config) === last(hit.meta_file))?.config;

async function change(work, done, ...areas) {
  try {
    await work();
    say(done);
  } catch (error) {
    say(error.message, "bad");
  }
  await Promise.all(areas.map((a) => a.reload()));
}

const settings = area(async () => {
  const all = (await whm("modsec_get_settings")).data.settings;
  const value = (s) => s.state || s.default;
  // What happens to bad requests comes first; the rest is seldom needed.
  const field = (s) => ({
    name: `s${s.setting_id}`,
    label: s.name,
    hint: s.description,
    kind: s.type === "radio" ? "select" : s.type === "number" ? "number" : "code",
    options: s.radio_options?.map((o) => [o.option, o.name]),
    value: value(s),
  });
  const engine = (s) => s.directive === "SecRuleEngine";
  return section(
    t("server.modsecurity.settings"),
    { about: t("server.modsecurity.settingsabout") },
    form({
      fields: [...all].sort((a, b) => engine(b) - engine(a)).map(field),
      submit: t("server.modsecurity.save"),
      run: async (v) => {
        const changed = all.filter((s) => v[`s${s.setting_id}`] !== value(s));
        const sent = {};
        changed.forEach((s, i) => {
          const typed = v[`s${s.setting_id}`];
          sent[`setting_id${i}`] = s.setting_id;
          if (typed === "") sent[`remove${i}`] = 1;
          else sent[`state${i}`] = typed;
        });
        if (changed.length) await whm("modsec_batch_settings", sent);
        say(t("server.modsecurity.saved"));
        await settings.reload();
      },
    }),
  );
});

const log = area(async () => {
  const [found, known] = await Promise.all([whm("modsec_get_log"), whm("modsec_get_configs")]);
  files = known.data.configs;
  const rows = Array.isArray(found.data) ? found.data : found.data.data;
  return section(
    t("server.modsecurity.log"),
    { about: t("server.modsecurity.logabout"), actions: button(t("server.modsecurity.reload"), () => log.reload()) },
    table(
      {
        name: t("server.modsecurity.log"),
        rows,
        empty: empty(t("server.modsecurity.nolog")),
        find: t("server.modsecurity.findlog"),
        columns: [
          { name: t("server.modsecurity.when"), value: moment, show: (h) => timeOf(moment(h)) },
          { name: t("server.modsecurity.request"), value: (h) => `${h.http_method} ${h.host}${h.path}`, show: (h) => code(`${h.http_method} ${h.host}${h.path}`), wide: true },
          { name: t("server.modsecurity.from"), value: (h) => h.ip, show: (h) => code(h.ip) },
          { name: t("server.modsecurity.rule"), value: (h) => `${h.meta_id} ${h.meta_msg}`, sort: (h) => h.meta_id, wide: true },
          { name: t("server.modsecurity.result"), value: result, show: (h) => badge(h.http_status >= 400 ? "bad" : "info", result(h)) },
        ],
        actions: (h) => [
          h.meta_id && configOf(h) && button(t("server.modsecurity.ruleoff"), () => ruleOff(h), { about: String(h.meta_id) }),
          h.reportable === 1 && button(t("server.modsecurity.report"), () => report(h), { about: String(h.meta_id) }),
        ],
      },
      views.log,
    ),
  );
});

/** A Unix time from the server's clock and its distance to UTC, in minutes. */
const moment = (h) => Date.parse(`${h.timestamp.replace(" ", "T")}Z`) / 1000 - h.timezone * 60;
const result = (h) => (h.http_status >= 400 ? t("server.modsecurity.refused", { status: h.http_status }) : t("server.modsecurity.noticed"));

function report(hit) {
  ask({
    title: t("server.modsecurity.reporttitle", { id: hit.meta_id }),
    text: [hit.meta_msg, t("server.modsecurity.reporttext")],
    fields: [
      { name: "email", label: t("server.modsecurity.email"), kind: "email", required: true },
      { name: "type", label: t("server.modsecurity.reportkind"), kind: "select", options: ["falsepositive", "breaks", "other"].map((k) => [k, t(`server.modsecurity.problems.${k}`)]) },
      { name: "message", label: t("server.modsecurity.reportmessage"), kind: "textarea", rows: 4, required: true },
    ],
    submit: t("server.modsecurity.reportgo"),
    run: async (v) => {
      await whm("modsec_report_rule", { ...v, row_ids: hit.id, send: 1 });
      say(t("server.modsecurity.reported"));
    },
  });
}

/** Changes one rule and puts the change into use, or takes it back. */
async function switchRule(name, config, id) {
  await whm(name, { config, id });
  try {
    await whm("modsec_deploy_rule_changes", { config });
  } catch (error) {
    await whm("modsec_discard_rule_changes", { config });
    throw error;
  }
}

function ruleOff(hit) {
  ask({
    title: t("server.modsecurity.ruleofftitle", { id: hit.meta_id }),
    text: [hit.meta_msg, t("server.modsecurity.ruleofftext")],
    submit: t("server.modsecurity.ruleoff"),
    danger: true,
    run: async () => {
      await switchRule("modsec_disable_rule", configOf(hit), hit.meta_id);
      say(t("server.modsecurity.nowruleoff", { id: hit.meta_id }));
      return rules.reload;
    },
  });
}

const rules = area(async () => {
  const vendors = (await whm("modsec_get_vendors")).data.vendors;
  const own = (await whm("modsec_get_config_text", { config: OWN })).data.text;
  const parts = await Promise.all(vendors.map(async (v) => {
    const { chunks } = (await whm("modsec_get_rules", { vendor_id: v.vendor_id, exclude_other_directives: 1, exclude_bare_comments: 1 })).data;
    return set(v, chunks.filter((r) => r.disabled));
  }));
  return [
    parts,
    section(
      t("server.modsecurity.sets"),
      { about: t("server.modsecurity.setsabout"), actions: button(t("server.modsecurity.addset"), addSet) },
    ),
    section(
      t("server.modsecurity.own"),
      { about: t("server.modsecurity.ownabout") },
      form({
        fields: [{ name: "text", label: t("server.modsecurity.owntext"), kind: "textarea", rows: 10, value: own, example: 'SecRule ARGS:x "@contains bad" "id:1000,phase:2,deny"' }],
        submit: t("server.modsecurity.saveown"),
        run: async ({ text }) => {
          await whm("modsec_assemble_config_text", { config: OWN, text, init: 1, final: 1 });
          try {
            await whm("modsec_deploy_rule_changes", { config: OWN });
          } catch (error) {
            await whm("modsec_discard_rule_changes", { config: OWN });
            throw error;
          }
          say(t("server.modsecurity.ownsaved"));
        },
      }),
    ),
  ];
});

/** First shows what is at the address, then asks whether to use it. */
function addSet() {
  ask({
    title: t("server.modsecurity.addset"),
    text: t("server.modsecurity.addsettext"),
    fields: [{ name: "url", label: t("server.modsecurity.seturl"), kind: "url", pattern: "https://.*", hint: t("server.modsecurity.seturlhint"), required: true }],
    submit: t("server.modsecurity.look"),
    run: async ({ url }) => {
      const { data } = await whm("modsec_preview_vendor", { url });
      return () => ask({
        title: t("server.modsecurity.setfound", { name: data.name }),
        text: [data.description, code(data.archive_url)],
        submit: t("server.modsecurity.addset"),
        run: async () => {
          await whm("modsec_add_vendor", { url, enabled: 1 });
          say(t("server.modsecurity.setadded", { name: data.name }));
          return rules.reload;
        },
      });
    },
  });
}

/** What only a set of another provider has. The system updates its own. */
function provided(vendor) {
  const follows = vendor.update === 1;
  const id = { vendor_id: vendor.vendor_id };
  const { name } = vendor;
  return [
    facts([
      [t("server.modsecurity.from_provider"), code(vendor.installed_from)],
      [t("server.modsecurity.updates"), t(follows ? "server.modsecurity.daily" : "server.modsecurity.byhand")],
    ]),
    el("div", { class: "row" },
      button(t("server.modsecurity.updateset"), () =>
        change(() => whm("modsec_update_vendor", { url: vendor.installed_from }), t("server.modsecurity.setupdated", { name }), rules), { about: name }),
      button(t(follows ? "server.modsecurity.unfollow" : "server.modsecurity.follow"), () =>
        change(() => whm(follows ? "modsec_disable_vendor_updates" : "modsec_enable_vendor_updates", id), t(follows ? "server.modsecurity.unfollowed" : "server.modsecurity.followed", { name }), rules), { about: name }),
      button(t("server.modsecurity.removeset"), () => ask({
        title: t("server.modsecurity.removesettitle", { name }),
        text: t("server.modsecurity.removesettext"),
        submit: t("server.modsecurity.removeset"),
        danger: true,
        run: async () => {
          await whm("modsec_remove_vendor", id);
          say(t("server.modsecurity.setremoved", { name }));
          return rules.reload;
        },
      }), { about: name, kind: "danger" })),
  ];
}

/** A set of rules: its files, and the rules in them that are turned off. */
function set(vendor, off) {
  const on = vendor.enabled === 1;
  const flip = (name, config, done) => change(() => whm(name, { config }), done, rules);
  return section(
    vendor.name,
    {
      about: vendor.description,
      actions: button(t(on ? "server.modsecurity.setoff" : "server.modsecurity.seton"), () =>
        change(
          () => whm(on ? "modsec_disable_vendor" : "modsec_enable_vendor", { vendor_id: vendor.vendor_id }),
          t(on ? "server.modsecurity.nowsetoff" : "server.modsecurity.nowseton", { name: vendor.name }),
          rules,
        ), { kind: on ? "danger" : "main" }),
    },
    !on && note("warn", el("p", {}, t("server.modsecurity.setisoff"))),
    vendor.installed_from && provided(vendor),
    off.length > 0 && [
      el("h3", {}, t("server.modsecurity.offrules")),
      table(
        {
          name: t("server.modsecurity.offrules"),
          rows: off,
          columns: [
            { name: t("server.modsecurity.rule"), value: (r) => r.id },
            { name: t("server.modsecurity.message"), value: (r) => r.meta_msg, wide: true },
          ],
          actions: (r) =>
            button(t("server.modsecurity.ruleon"), () =>
              change(() => switchRule("modsec_undisable_rule", r.config, r.id), t("server.modsecurity.nowruleon", { id: r.id }), rules), { about: String(r.id) }),
        },
        views.rules,
      ),
    ],
    el("details", {}, el("summary", {}, t("server.modsecurity.files")),
      table(
        {
          name: t("server.modsecurity.files"),
          rows: vendor.configs,
          find: t("server.modsecurity.findfile"),
          columns: [
            { name: t("server.modsecurity.file"), value: (f) => last(f.config), show: (f) => code(last(f.config)), wide: true },
            { name: t("server.modsecurity.state"), value: (f) => t(f.active ? "server.modsecurity.used" : "server.modsecurity.unused"), show: (f) => badge(f.active ? "good" : "info", t(f.active ? "server.modsecurity.used" : "server.modsecurity.unused")) },
          ],
          actions: (f) => {
            const name = last(f.config);
            return f.active
              ? button(t("server.modsecurity.notuse"), () => flip("modsec_make_config_inactive", f.config, t("server.modsecurity.nowunused", { name })), { about: name })
              : button(t("server.modsecurity.use"), () => flip("modsec_make_config_active", f.config, t("server.modsecurity.nowused", { name })), { about: name });
          },
        },
        views.files,
      )),
  );
}

const start = area(async () => {
  const { data } = await whm("modsec_is_installed");
  if (data.data.installed !== 1) return note("info", el("p", {}, t("server.modsecurity.missing")));
  return [settings, log, rules];
});
show(start);
