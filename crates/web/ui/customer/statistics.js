import { badge, button, bytes, code, dateOf, el, may, note, number, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { field } from "../kit/form.js";
import { bar, gauge, measure, measures } from "../kit/gauge.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { picker } from "../shared/websites.js";

const views = { websites: memory({ sort: 1, down: true }), months: memory({ down: true }), days: memory({ down: true }), choices: memory() };
/** `yyyy-mm` in words. */
const monthName = (month) => new Intl.DateTimeFormat(document.documentElement.lang, { month: "long", year: "numeric", timeZone: "UTC" }).format(new Date(`${month}-01`));
/** Dates without a time are days of the server, not of the visitor's own time zone. */
const day = (date) => dateOf(`${date}T12:00:00`);
const sum = (rows, key) => rows.reduce((all, row) => all + row[key], 0);

const traffic = area(async () => {
  const found = await uapi("PanelKeel/get_traffic_summary");
  const websites = Object.entries(found.websites).map(([name, amount]) => ({ name, amount }));
  const months = Object.entries(found.months).map(([name, amount]) => ({ name, amount }));
  const amount = (rows) => {
    const most = Math.max(...rows.map((r) => r.amount));
    return { name: t("customer.statistics.traffic"), value: (r) => r.amount, show: (r) => [bytes(r.amount), bar(r.amount, most)] };
  };
  return [
    Boolean(found.stopped) && note("bad", el("p", {}, t("customer.statistics.stopped"))),
    measures(gauge(t("customer.statistics.thismonth"), found.used, found.limit, bytes)),
    websites.length > 0 && table(
      {
        name: t("customer.statistics.perwebsite"),
        rows: websites,
        find: t("websites.find"),
        columns: [{ name: t("websites.website"), value: (w) => w.name, wide: true }, amount(websites)],
      },
      views.websites,
    ),
    months.length > 1 && table(
      {
        name: t("customer.statistics.permonth"),
        rows: months,
        columns: [{ name: t("customer.statistics.month"), value: (m) => monthName(m.name), sort: (m) => m.name }, amount(months)],
      },
      views.months,
    ),
  ];
});

/** What visitors sent is only shown as text, never as a link: others choose it. */
function top(title, about, rows, name) {
  if (!rows.length) return null;
  return section(
    title,
    { about },
    table({
      name: title,
      rows,
      columns: [
        { name, value: (r) => r.name, show: (r) => code(r.name), wide: true },
        { name: t("customer.statistics.requests"), value: (r) => r.count, show: (r) => number(r.count), number: true },
      ],
    }, memory({ sort: 1, down: true })),
  );
}

const visits = area(async () => {
  const websites = (await uapi("LangPHP/php_get_vhost_versions")).map((w) => w.vhost);
  const where = picker({ name: "website", label: t("websites.website"), options: websites, changed: () => {
    month = "";
    numbers.reload();
  } });
  let month = "";
  const numbers = area(async () => {
    const found = await uapi("PanelKeel/get_visits_summary", { domain: where.value(), month });
    const days = Object.entries(found.days).map(([date, d]) => ({ date, ...d }));
    if (!found.months.length) return empty(t("customer.statistics.none"));
    const choice = field({ name: "month", label: t("customer.statistics.month"), kind: "select", value: found.month,
      options: [...new Set([...found.months, found.month])].sort().reverse().map((m) => [m, monthName(m)]) });
    choice.querySelector("select").addEventListener("change", (event) => {
      month = event.target.value;
      numbers.reload();
    });
    const most = Math.max(...days.map((d) => d.visits));
    const amount = (key, name) => ({ name, value: (d) => d[key], show: (d) => number(d[key]), number: true });
    const codes = Object.entries(found.codes).map(([name, count]) => ({ name, count }));
    return [
      el("div", { class: "row" }, choice),
      measures(
        measure(t("customer.statistics.visits"), number(sum(days, "visits")), el("p", { class: "hint" }, t("customer.statistics.visitshint"))),
        measure(t("customer.statistics.pages"), number(sum(days, "pages")), el("p", { class: "hint" }, t("customer.statistics.pageshint"))),
        measure(t("customer.statistics.robots"), number(found.robots), el("p", { class: "hint" }, t("customer.statistics.robotshint"))),
      ),
      days.length > 0 && table(
        {
          name: t("customer.statistics.days"),
          rows: days,
          columns: [
            { name: t("customer.statistics.day"), value: (d) => d.date, show: (d) => day(d.date) },
            { ...amount("visits", t("customer.statistics.visits")), number: false, show: (d) => [number(d.visits), bar(d.visits, most)] },
            amount("pages", t("customer.statistics.pages")),
            amount("hits", t("customer.statistics.hits")),
            { name: t("customer.statistics.traffic"), value: (d) => d.bytes, show: (d) => bytes(d.bytes), number: true },
          ],
        },
        views.days,
      ),
      top(t("customer.statistics.toppages"), "", found.pages, t("customer.statistics.address")),
      top(t("customer.statistics.referrers"), t("customer.statistics.referrersabout"), found.referrers, t("customer.statistics.from")),
      top(t("customer.statistics.codes"), t("customer.statistics.codesabout"), codes, t("customer.statistics.code")),
    ];
  });
  return [where.box, numbers];
});

const choices = area(async () => {
  const websites = await uapi("PanelKeel/list_visit_counting");
  const set = (w) => async () => {
    await uapi("PanelKeel/set_visit_counting", { domain: w.website, counted: w.counted ? 0 : 1 });
    say(t(w.counted ? "customer.statistics.nowoff" : "customer.statistics.nowon", { name: w.website }));
    await choices.reload();
  };
  return table({
    name: t("customer.statistics.choose"),
    rows: websites,
    find: t("websites.find"),
    columns: [
      { name: t("websites.website"), value: (w) => w.website, wide: true },
      { name: t("customer.statistics.visitors"), value: (w) => t(w.counted ? "customer.statistics.on" : "customer.statistics.off"), show: (w) => badge(w.counted ? "good" : "", t(w.counted ? "customer.statistics.on" : "customer.statistics.off")) },
    ],
    actions: (w) => [button(t(w.counted ? "customer.statistics.turnoff" : "customer.statistics.turnon"), set(w), { about: w.website })],
  }, views.choices);
});

show(
  may("bandwidth") && section(t("customer.statistics.traffic"), { about: t("customer.statistics.trafficabout") }, traffic),
  may("awstats") && section(t("customer.statistics.visitors"), { about: t("customer.statistics.visitorsabout") }, visits),
  may("awstats") && section(t("customer.statistics.choose"), { about: t("customer.statistics.chooseabout") }, choices),
);
