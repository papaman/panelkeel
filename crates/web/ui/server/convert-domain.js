// An addon domain that becomes an account of its own, and how far each conversion is.
import { badge, button, code, el, facts, link, may, note, number, t, timeOf } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { suggestion } from "../shared/user-name.js";

const views = { domains: memory(), jobs: memory({ sort: 2, down: true }) };
const STATES = {
  QUEUED: ["info", t("server.convert-domain.queued")],
  INPROGRESS: ["info", t("server.convert-domain.running")],
  "IN PROGRESS": ["info", t("server.convert-domain.running")],
  DONE: ["good", t("server.convert-domain.done")],
  SKIPPED: ["warn", t("server.convert-domain.skipped")],
  FAILED: ["bad", t("server.convert-domain.failed")],
};
let timer;
let running = false;

const domains = area(async () => {
  const all = Object.entries((await whm("convert_addon_list_addon_domains")).data).map(([domain, d]) => ({ domain, ...d }));
  return table(
    {
      name: t("server.convert-domain.domains"),
      rows: all,
      empty: empty(t("server.convert-domain.none")),
      find: t("customer.domains.find"),
      columns: [
        { name: t("customer.domains.domain"), value: (d) => d.domain, show: (d) => el("strong", {}, d.domain), wide: true },
        { name: t("frame.user"), value: (d) => d.owner, show: (d) => (may("acct-summary") ? link(d.owner, screenAt("account", { user: d.owner })) : d.owner) },
        { name: t("customer.domains.folder"), value: (d) => d.docroot, show: (d) => code(d.docroot) },
      ],
      actions: (d) => [button(t("server.convert-domain.convert"), () => begin(d), { about: d.domain })],
    },
    views.domains,
  );
});

async function begin({ domain }) {
  let has, choices, packages;
  try {
    [has, choices, packages] = await Promise.all([
      whm("convert_addon_fetch_domain_details", { domain }).then((a) => a.data),
      whm("panelkeel_convert_addon_choices", { domain }).then((a) => a.data),
      may("list-pkgs") ? whm("listpkgs").then((a) => a.data.pkg.map((p) => p.name)) : ["default"],
    ]);
  } catch (error) {
    return say(error.message, "bad");
  }
  const title = t("server.convert-domain.title", { domain });
  if (choices.obstacle) return showDialog({ title, content: note("warn", choices.obstacle) });
  ask({
    title,
    text: [
      t("server.convert-domain.text", { user: has.owner }),
      facts([
        [t("server.convert-domain.mailboxes"), number(has.number_of_email_accounts)],
        [t("server.convert-domain.forwarders"), number(has.number_of_email_forwarders + has.number_of_domain_forwarders)],
        [t("server.convert-domain.responders"), number(has.number_of_autoresponders)],
      ]),
      t("server.convert-domain.ftp"),
    ],
    fields: [
      { name: "username", label: t("server.create-account.user"), kind: "code", required: true, most: 16, pattern: "[a-z][a-z0-9]*", value: suggestion(domain), hint: t("server.create-account.userhint") },
      { name: "pkgname", label: t("server.accounts.package"), kind: "select", options: packages, value: "default" },
      ...choices.databases.map((db, i) => ({
        name: `db${i}`,
        label: t("server.convert-domain.database", { name: db }),
        kind: "select",
        options: [["", t("server.convert-domain.stay")], ["move", t("server.convert-domain.move")], ["copy", t("server.convert-domain.copy")]],
        hint: i === 0 && t("server.convert-domain.databasehint"),
      })),
      ...choices.users.map((user, i) => ({
        name: `user${i}`,
        label: t("server.convert-domain.user", { name: user }),
        kind: "checkbox",
        hint: i === 0 && t("server.convert-domain.userhint"),
      })),
    ],
    submit: t("server.convert-domain.convert"),
    run: async (v) => {
      const order = { domain, username: v.username, pkgname: v.pkgname };
      choices.databases.forEach((db, i) => {
        if (v[`db${i}`] === "move") order[`movemysqldb-${i}`] = db;
        // The new name without the old account's prefix. The server puts the new one in front.
        if (v[`db${i}`] === "copy") order[`copymysqldb-${db}`] = db.slice(db.indexOf("_") + 1);
      });
      choices.users.forEach((user, i) => {
        if (v[`user${i}`]) order[`movemysqluser-${i}`] = user;
      });
      await whm("convert_addon_initiate_conversion", order);
      say(t("server.convert-domain.begun", { domain }));
      return jobs.reload;
    },
  });
}

async function steps(job) {
  let d;
  try {
    d = (await whm("convert_addon_fetch_conversion_details", { job_id: job.job_id })).data;
  } catch (error) {
    return say(error.message, "bad");
  }
  const list = d.steps.map((s) =>
    el("li", {}, badge(...STATES[s.status]), ` ${s.step_name}`, s.warnings.split("\n").filter(Boolean).map((w) => el("p", { class: "hint" }, w))),
  );
  showDialog({
    title: d.domain,
    content: [el("p", {}, badge(...STATES[d.job_status])), list.length > 0 && el("ol", { class: "plain" }, list)].filter(Boolean),
  });
}

const jobs = area(async () => {
  clearTimeout(timer);
  const { conversions } = (await whm("convert_addon_list_conversions")).data;
  const busy = conversions.some((j) => j.status === "IN PROGRESS");
  if (busy) timer = setTimeout(() => jobs.reload(), 3000);
  // The domain is in another list now.
  if (running && !busy) domains.reload();
  running = busy;
  return section(
    t("server.convert-domain.conversions"),
    { about: t("server.convert-domain.conversionsabout") },
    table(
      {
        name: t("server.convert-domain.conversions"),
        rows: conversions,
        empty: empty(t("server.convert-domain.noconversions")),
        columns: [
          { name: t("customer.domains.domain"), value: (j) => j.domain, wide: true },
          { name: t("server.convert-domain.accounts"), value: (j) => j.target_acct, show: (j) => t("server.convert-domain.fromto", { from: j.source_acct, to: j.target_acct }) },
          { name: t("server.transfers.begun"), value: (j) => j.start_time || Infinity, show: (j) => (j.start_time ? timeOf(j.start_time) : "–") },
          { name: t("server.accounts.state"), value: (j) => STATES[j.status][1], show: (j) => badge(...STATES[j.status]) },
        ],
        actions: (j) => [button(t("server.convert-domain.steps"), () => steps(j), { about: j.domain })],
      },
      views.jobs,
    ),
  );
});

show(domains, jobs);
