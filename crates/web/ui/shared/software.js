// Work on the server's programs, which goes on by itself: starting it, watching it, and the last pieces of it.
import { badge, button, el, note, t, timeOf } from "../kit/dom.js";
import { SignedOut, whm } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { empty, say, section } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const about = (j) => [...j.install, ...j.uninstall, ...j.upgrade].join(", ");
const find = async (id) => (await whm("panelkeel_software_jobs")).data.jobs.find((j) => j.id === id);

/** Shows the log while it grows. The work goes on when the dialog is closed. `changed()` runs at the end. */
export async function follow(id, title, changed = () => {}) {
  const text = el("pre", { tabindex: "0", role: "region", "aria-label": title });
  const state = el("p", { role: "status" }, t("software.running"));
  const box = showDialog({ title, content: [state, text] });
  let offset = 0;
  for (;;) {
    try {
      const more = (await whm("package_manager_get_build_log", { build: id, offset })).data;
      if (more.content.length) {
        const atEnd = text.scrollTop + text.clientHeight >= text.scrollHeight - 20;
        text.append(`${more.content.join("\n")}\n`);
        if (atEnd) text.scrollTop = text.scrollHeight;
      }
      const moved = more.offset !== offset;
      offset = more.offset;
      if (!more.still_running && !moved) break;
    } catch (error) {
      if (error instanceof SignedOut) return;
      // The panel is away for a moment while it updates itself. The work goes on without it.
      state.textContent = t("software.away");
    }
    await sleep(1000);
  }
  const job = await find(id);
  const ended = [t(job?.ok ? "software.done" : "software.failed"), job?.message].filter(Boolean).join(" ");
  state.textContent = ended;
  if (!text.textContent) text.remove();
  if (!box.open) say(ended, job?.ok ? "good" : "bad");
  await changed();
}

const names = (label, list) => list.length > 0 && el("p", {}, el("strong", {}, label), ` ${list.join(", ")}`);

/** Says what a change of packages means, and starts it after a yes. */
export async function changePackages({ title, text, submit, danger, changed, ...change }) {
  const plan = (await whm("panelkeel_plan_packages", change)).data;
  ask({
    title,
    text: [
      [text].flat(),
      plan.notes.map((n) => note("info", n)),
      names(t("software.installs"), plan.install),
      names(t("software.updates"), plan.upgrade),
      names(t("software.removes"), plan.uninstall),
    ].flat().filter(Boolean),
    submit,
    danger,
    run: async () => {
      const { build } = (await whm("package_manager_submit_actions", change)).data;
      return () => follow(build, title, changed);
    },
  });
}

/** For buttons: an error becomes a message. */
export const attempt = (work) => async () => {
  try {
    await work();
  } catch (error) {
    if (!(error instanceof SignedOut)) say(error.message, "bad");
  }
};

const state = (j) => {
  if (j.active) return badge("info", t("software.active"));
  return [j.ok ? badge("good", t("software.succeeded")) : badge("bad", t("software.unsuccessful")), j.message && el("p", { class: "hint" }, j.message)];
};
const what = { change: t("software.change"), upgrade: t("software.upgrade"), refresh: t("software.refresh"), repair: t("software.repair"), look: t("software.look"), update_panel: t("software.update_panel"), repair_panel: t("software.repair_panel") };
const view = memory({ sort: 2, down: true });

/** The last pieces of work with their logs. */
export async function lastWork(changed) {
  const { jobs } = (await whm("panelkeel_software_jobs")).data;
  return section(
    t("software.last"),
    { about: t("software.lastabout") },
    table(
      {
        name: t("software.last"),
        rows: jobs,
        empty: empty(t("software.nothing")),
        columns: [
          { name: t("software.what"), value: (j) => `${what[j.kind]} ${about(j)}`, show: (j) => [what[j.kind], about(j) && el("p", { class: "hint" }, about(j))].filter(Boolean), wide: true },
          { name: t("software.state"), value: (j) => (j.active ? 2 : j.ok), show: (j) => [state(j)].flat().filter(Boolean), wide: true },
          { name: t("software.time"), value: (j) => j.id, show: (j) => timeOf(j.started) },
        ],
        actions: (j) => button(t("software.log"), () => follow(j.id, t("software.logtitle", { id: j.id }), j.active ? changed : undefined), { about: String(j.id) }),
      },
      view,
    ),
  );
}
