import { badge, button, code, el, facts, note, t, timeOf } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { attempt, follow, lastWork } from "../shared/software.js";

const view = memory();
const start = async (title, name, params) => follow((await whm(name, params)).data.job, title, everything.reload);

const everything = area(async () => {
  const now = (await whm("panelkeel_updates")).data;
  return [
    section(t("server.updates.system"), { about: t("server.updates.systemabout"), actions: systemActions(now) }, systemList(now)),
    section(t("server.updates.panel"), { about: t("server.updates.panelabout"), actions: panelActions(now) }, panelState(now)),
    section(t("server.updates.when"), { about: t("server.updates.whenabout") }, preferences(now)),
    await lastWork(everything.reload),
  ];
});

const systemActions = (now) => [
  now.packages.length > 0 && now.system !== "never" && button(t("server.updates.updateall"), () => updateSystem(now), { kind: "main" }),
  button(t("server.updates.refresh"), attempt(() => start(t("server.updates.refresh"), "panelkeel_refresh_packages"))),
].filter(Boolean);

const systemList = (now) =>
  table(
    {
      name: t("server.updates.system"),
      rows: now.packages,
      empty: empty(t("server.updates.uptodate")),
      find: now.packages.length > 10 && t("server.updates.find"),
      columns: [
        {
          name: t("server.updates.package"),
          value: (p) => p.package,
          show: (p) => [code(p.package), p.security === 1 && [" ", badge("warn", t("server.updates.security"))], el("p", { class: "hint" }, p.about)].flat().filter(Boolean),
          wide: true,
        },
        { name: t("server.updates.now"), value: (p) => p.version_installed, show: (p) => code(p.version_installed) },
        { name: t("server.updates.new"), value: (p) => p.version_latest, show: (p) => code(p.version_latest) },
      ],
    },
    view,
  );

function updateSystem(now) {
  const kernel = now.packages.some((p) => p.kernel);
  ask({
    title: t("server.updates.updateall"),
    text: t("server.updates.updatetext"),
    fields: [
      { name: "only_needed", label: t("server.updates.onlyours"), kind: "checkbox", hint: t("server.updates.onlyourshint") },
      kernel && { name: "kernel", label: t("server.updates.kernel"), kind: "checkbox", hint: t("server.updates.kernelhint") },
    ].filter(Boolean),
    submit: t("server.updates.update"),
    run: async (v) => {
      const { job } = (await whm("panelkeel_update_system", { only_needed: Number(v.only_needed), kernel: Number(v.kernel ?? 0) })).data;
      return () => follow(job, t("server.updates.updateall"), everything.reload);
    },
  });
}

const isNew = (now) => now.newest !== now.version;

const panelActions = (now) => [
  now.can_update === 1 && isNew(now) && now.panel !== "never" && button(t("server.updates.updatepanel"), () => updatePanel(now), { kind: "main" }),
  now.can_update === 1 && button(t("server.updates.look"), attempt(() => start(t("server.updates.look"), "panelkeel_look_for_update"))),
  button(t("server.updates.repair"), repairPanel),
].filter(Boolean);

const panelState = (now) => [
  facts([
    [t("server.updates.version"), now.version],
    now.can_update === 1 && [t("server.updates.newest"), now.newest],
    now.looked && [t("server.updates.looked"), timeOf(now.looked)],
  ].filter(Boolean)),
  now.can_update === 0 && note("info", t("server.updates.cannot")),
];

/** The documented function. Its answer names the job as the number of a process. */
const panelWork = (title, params) => async () => {
  const { pid } = (await whm("start_cpanel_update", params)).data;
  return () => follow(pid, title, () => setTimeout(() => location.assign(screenAt("updates")), 2000));
};

const updatePanel = (now) =>
  ask({
    title: t("server.updates.updatetitle", { version: now.newest }),
    text: t("server.updates.updatepaneltext"),
    submit: t("server.updates.updatepanel"),
    run: panelWork(t("server.updates.updatepanel")),
  });

const repairPanel = () =>
  ask({
    title: t("server.updates.repair"),
    text: t("server.updates.repairtext"),
    submit: t("server.updates.repair"),
    run: panelWork(t("server.updates.repair"), { mode: "sync" }),
  });

function preferences(now) {
  const often = [["daily", t("server.updates.daily")], ["manual", t("server.updates.manual")], ["never", t("server.updates.never")]];
  const tiers = [
    ["lts", t("server.updates.lts")],
    ["stable", t("server.updates.stable")],
    ["release", t("server.updates.release")],
    ["current", t("server.updates.current")],
    ["edge", t("server.updates.edge")],
  ];
  return form({
    fields: [
      { name: "system", label: t("server.updates.system"), kind: "select", options: often, value: now.system },
      { name: "panel", label: t("server.updates.panel"), kind: "select", options: often, value: now.panel },
      { name: "tier", label: t("server.updates.tier"), kind: "select", options: tiers, value: now.tier, hint: t("server.updates.tierhint") },
    ],
    submit: t("server.updates.save"),
    run: async (values) => {
      await whm("panelkeel_set_updates", values);
      say(t("server.updates.saved"));
      await everything.reload();
    },
  });
}

show(everything);
