import { badge, button, code, el, many, note, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { field } from "../kit/form.js";
import { area, query, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const SPANS = [[3600, "server.log.hour"], [86400, "server.log.day"], [604800, "server.log.week"], [2592000, "server.log.month"]];
const chosen = {
  text: query("text"),
  problems: query("problems") === "1",
  seconds: SPANS.some(([s]) => String(s) === query("seconds")) ? query("seconds") : "86400",
};
const view = memory({ down: true });
const when = new Intl.DateTimeFormat(document.documentElement.lang, { dateStyle: "short", timeStyle: "medium" });
const LEVELS = { error: ["bad", "server.log.error"], warn: ["warn", "server.log.warn"], info: ["good", "server.log.info"], debug: ["info", "server.log.debug"] };

function level(entry) {
  const [kind, text] = LEVELS[entry.level] ?? LEVELS.info;
  return badge(kind, t(text));
}

const list = area(async () => {
  const { entries, more, left_out: left, debug } = (await whm("panelkeel_log", { ...chosen, problems: Number(chosen.problems), last: 500 })).data;
  return [
    debug === 1 && note("info", el("p", {}, t("server.log.debugon")), button(t("server.log.debugoff"), () => detailed(0))),
    left.length > 0 && note("warn", left.map((l) => el("p", {}, l))),
    more > 0 && el("p", { class: "about" }, many("server.log.more", more)),
    table(
      {
        name: t("server.log.name"),
        rows: entries.map((e, at) => ({ ...e, at })),
        empty: t("server.log.none"),
        columns: [
          // Entries of the same moment keep the order in which they were written.
          { name: t("server.log.time"), value: (e) => e.time, sort: (e) => e.at, show: (e) => el("time", { datetime: e.time }, when.format(new Date(e.time))) },
          { name: t("server.log.level"), value: (e) => t((LEVELS[e.level] ?? LEVELS.info)[1]), show: level },
          { name: t("server.log.program"), value: (e) => e.program ?? "" },
          { name: t("server.log.what"), value: (e) => e.readable, show: (e) => code(e.readable), wide: true },
        ],
        actions: (e) => e.request && e.request !== chosen.text && button(t("server.log.request"), () => open({ text: e.request }), { about: e.request }),
      },
      view,
    ),
    debug === 0 && el("div", { class: "row" }, button(t("server.log.debugstart"), () => detailed(1))),
  ];
});

/** Each search is an address of its own, so that the way back works. */
function open(changes) {
  const next = { ...chosen, ...changes };
  location.assign(screenAt("log", { ...(next.text && { text: next.text }), ...(next.problems && { problems: 1 }), seconds: next.seconds }));
}

async function detailed(on) {
  try {
    await whm("panelkeel_set_debug_log", { enabled: on });
    say(t(on ? "server.log.debugstarted" : "server.log.debugstopped"));
    await list.reload();
  } catch (error) {
    say(error.message, "bad");
  }
}

const search = el(
  "form",
  {
    class: "row tools-row",
    on: {
      submit: (event) => {
        event.preventDefault();
        const { text, seconds, problems } = search.elements;
        open({ text: text.value.trim(), seconds: seconds.value, problems: problems.checked });
      },
    },
  },
  field({ name: "text", label: t("server.log.find"), kind: "search", value: chosen.text }),
  field({ name: "seconds", label: t("server.log.span"), kind: "select", options: SPANS.map(([s, text]) => [String(s), t(text)]), value: chosen.seconds }),
  field({ name: "problems", label: t("server.log.problems"), kind: "checkbox", value: chosen.problems }),
  el("button", { class: "main" }, t("server.log.show")),
);

show(search, list);
