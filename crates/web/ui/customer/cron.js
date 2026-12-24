import { button, code, el, note, t } from "../kit/dom.js";
import { api2 } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const FIELDS = ["minute", "hour", "day", "month", "weekday"];
/** What people mostly want, and its text. */
const COMMON = {
  "* * * * *": t("customer.cron.minutely"),
  "*/5 * * * *": t("customer.cron.five"),
  "*/15 * * * *": t("customer.cron.fifteen"),
  "0 * * * *": t("customer.cron.hourly"),
  "0 */6 * * *": t("customer.cron.six"),
  "0 3 * * *": t("customer.cron.daily"),
  "0 3 * * 1": t("customer.cron.weekly"),
  "0 3 1 * *": t("customer.cron.monthly"),
};
const view = memory();
const when = (job) => FIELDS.map((f) => job[f]).join(" ");

const everything = area(async () => {
  const [lines, [{ email }]] = await Promise.all([api2("Cron", "fetchcron"), api2("Cron", "get_email")]);
  const jobs = lines.filter((l) => l.type === "command");
  const others = lines.filter((l) => l.type === "unknown" || (l.type === "variable" && l.key !== "MAILTO"));
  const told = lines.some((l) => l.type === "variable" && l.key === "MAILTO");
  return [
    section(
      t("customer.cron.jobs"),
      { about: t("customer.cron.jobsabout"), actions: button(t("customer.cron.add"), () => edit(), { kind: "main" }) },
      table(
        {
          name: t("customer.cron.jobs"),
          rows: jobs,
          empty: empty(t("customer.cron.nojobs")),
          find: t("customer.cron.find"),
          columns: [
            { name: t("customer.cron.command"), value: (j) => j.command, sort: (j) => j.line, show: (j) => code(j.command), wide: true },
            { name: t("customer.cron.when"), value: (j) => `${COMMON[when(j)] ?? ""} ${when(j)}`, show: (j) => [COMMON[when(j)] && el("div", {}, COMMON[when(j)]), code(when(j))] },
          ],
          actions: (j) => [
            button(t("customer.cron.edit"), () => edit(j), { about: j.command }),
            button(t("customer.cron.delete"), () => remove(j), { about: j.command, kind: "danger" }),
          ],
        },
        view,
      ),
      others.length > 0 && note("info",
        el("p", {}, t("customer.cron.others")),
        el("ul", { class: "plain" }, others.map((l) => el("li", {}, code(l.type === "variable" ? `${l.key}=${l.value}` : l.value))))),
    ),
    section(
      t("customer.cron.messages"),
      { about: t("customer.cron.messagesabout"), actions: button(t("customer.cron.change"), () => messages(email)) },
      el("p", {}, email ? code(email) : t(told ? "customer.cron.nowhere" : "customer.cron.mailbox")),
    ),
  ];
});

function edit(job) {
  const now = job ? when(job) : "0 3 * * *";
  const parts = now.split(" ");
  const boxes = FIELDS.map((name, i) => field({ name, label: texts[name], kind: "code", required: true, value: parts[i] }));
  const inputs = boxes.map((b) => b.querySelector("input"));
  const often = field({ name: "often", label: t("customer.cron.often"), kind: "select", value: COMMON[now] ? now : "", options: [["", t("customer.cron.own")], ...Object.entries(COMMON)] });
  const choice = often.querySelector("select");
  choice.addEventListener("change", () => {
    if (choice.value) choice.value.split(" ").forEach((v, i) => (inputs[i].value = v));
  });
  const follow = () => {
    const typed = inputs.map((i) => i.value.trim()).join(" ");
    choice.value = COMMON[typed] ? typed : "";
  };
  inputs.forEach((i) => i.addEventListener("input", follow));
  ask({
    title: t(job ? "customer.cron.edittitle" : "customer.cron.add"),
    fields: [
      { name: "command", label: t("customer.cron.command"), kind: "code", required: true, value: job?.command, hint: t("customer.cron.commandhint") },
      often,
      el("fieldset", {}, el("legend", {}, t("customer.cron.times")), el("div", { class: "checks" }, boxes), el("p", { class: "hint" }, t("customer.cron.timeshint"))),
    ],
    submit: t(job ? "customer.cron.save" : "customer.cron.add"),
    run: async ({ often: _, ...values }) => {
      await api2("Cron", job ? "edit_line" : "add_line", { ...values, linekey: job?.linekey });
      say(t(job ? "customer.cron.saved" : "customer.cron.added"));
      return everything.reload;
    },
  });
}
const texts = {
  minute: t("customer.cron.minute"),
  hour: t("customer.cron.hour"),
  day: t("customer.cron.day"),
  month: t("customer.cron.month"),
  weekday: t("customer.cron.weekday"),
};

function remove(job) {
  ask({
    title: t("customer.cron.deletetitle"),
    text: code(job.command),
    submit: t("customer.cron.delete"),
    danger: true,
    run: async () => {
      await api2("Cron", "remove_line", { linekey: job.linekey });
      say(t("customer.cron.deleted"));
      return everything.reload;
    },
  });
}

function messages(email) {
  ask({
    title: t("customer.cron.messages"),
    fields: [{ name: "email", label: t("customer.cron.address"), kind: "email", value: email, hint: t("customer.cron.addresshint") }],
    submit: t("customer.cron.save"),
    run: async (v) => {
      await api2("Cron", "set_email", v, { empty: true });
      say(t(v.email ? "customer.cron.addressset" : "customer.cron.addressoff", { email: v.email }));
      return everything.reload;
    },
  });
}

show(everything);
