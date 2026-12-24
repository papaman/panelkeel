// Work that the server does in the background, such as installing. Each list of
// it stays up to date by itself while something is waiting or running.
import { badge, button, code, el, t, timeOf } from "./dom.js";
import { SignedOut, uapi } from "./api.js";
import { show as showDialog } from "./dialog.js";
import { area, empty, say, section } from "./screen.js";
import { memory, table } from "./table.js";

const kinds = {
  install_site: t("jobs.install_site"),
  update_site: t("jobs.update_site"),
  copy_site: t("jobs.copy_site"),
  remove_site: t("jobs.remove_site"),
  create_repository: t("jobs.create_repository"),
  update_repository: t("jobs.update_repository"),
  deploy: t("jobs.deploy"),
  install_packages: t("jobs.install_packages"),
  install_library: t("jobs.install_library"),
  remove_library: t("jobs.remove_library"),
  web_app: t("jobs.web_app"),
};
const states = {
  waiting: ["info", t("jobs.waiting")],
  running: ["info", t("jobs.running")],
  succeeded: ["good", t("jobs.succeeded")],
  failed: ["bad", t("jobs.failed")],
  canceled: ["warn", t("jobs.canceled")],
};
const active = (job) => ["waiting", "running"].includes(job.state);

/** The text of a log. `load` returns `{ text }`. */
export function log(title, load) {
  const content = area(async () => {
    const { text } = await load();
    // A long line scrolls in its own box, which the keyboard must be able to reach.
    return text ? el("pre", { tabindex: "0", "aria-label": title }, text) : empty(t("jobs.nolog"));
  });
  showDialog({ title, content: [content, el("div", { class: "row" }, button(t("jobs.reload"), () => content.reload()))] });
}

/** The last jobs of these kinds. `changed()` runs when one of them has ended. */
export function jobs(only, changed) {
  const box = el("div");
  const view = memory({ sort: 2, down: true });
  let known;
  let shown, timer;

  const draw = () => {
    const now = JSON.stringify(known);
    if (now === shown) return;
    shown = now;
    const had = box.contains(document.activeElement);
    box.replaceChildren(...(known.length ? [list()] : []));
    if (had) box.querySelector("button")?.focus({ preventScroll: true });
  };
  const list = () =>
    section(
      t("jobs.title"),
      { about: t("jobs.about") },
      table(
        {
          name: t("jobs.title"),
          rows: known,
          columns: [
            { name: t("jobs.what"), value: (j) => `${kinds[j.kind]} ${j.target}`, show: (j) => [el("strong", {}, kinds[j.kind]), " ", code(j.target)], wide: true },
            { name: t("jobs.state"), value: (j) => states[j.state][1], show: stateOf, wide: true },
            { name: t("jobs.time"), value: (j) => j.queued, show: (j) => timeOf(j.queued) },
          ],
          actions: (j) => [
            button(t("jobs.log"), () => log(t("jobs.logtitle", { what: kinds[j.kind], target: j.target }), () => uapi("PanelKeelApps/get_job_log", { id: j.id })), { about: j.target }),
            active(j) && button(t("jobs.cancel"), () => cancel(j), { about: j.target, kind: "danger" }),
          ].filter(Boolean),
        },
        view,
      ),
    );
  const stateOf = (j) => [badge(...states[j.state]), j.message && el("p", { class: "hint" }, j.message)].filter(Boolean);

  async function cancel(job) {
    try {
      await uapi("PanelKeelApps/cancel_job", { id: job.id });
      await box.reload();
    } catch (error) {
      say(error.message, "bad");
    }
  }

  box.reload = async () => {
    clearTimeout(timer);
    try {
      const all = (await uapi("PanelKeelApps/list_jobs")).filter((j) => only.includes(j.kind));
      // Also what began and ended since the last look, but nothing from before this page was opened.
      const ended = all.filter((j) => !active(j) && known && !known.some((k) => k.id === j.id && !active(k)));
      known = all;
      draw();
      for (const j of ended) {
        const text = t("jobs.ended", { what: kinds[j.kind], target: j.target, state: states[j.state][1] });
        say([text, j.message].filter(Boolean).join(" "), j.state === "succeeded" ? "good" : "bad");
      }
      if (ended.length) await changed();
    } catch (error) {
      if (error instanceof SignedOut) return;
      // The next look may succeed, and the list still says what was known.
    }
    if (known?.some(active)) timer = setTimeout(box.reload, 2000);
  };
  box.reload();
  return box;
}
