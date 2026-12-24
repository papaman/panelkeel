import { bytes, button, code, el, facts, link, many, may, number, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { show as showDialog } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { bar, measure, measures } from "../kit/gauge.js";
import { area, empty, query, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { SPANS, since, spanOf } from "../shared/deliveries.js";

const span = spanOf(query("span"));
const start = since(span);
const views = { accounts: memory({ sort: 2, down: true }) };

const chooser = field({ name: "span", label: t("deliveries.span"), kind: "select", options: SPANS, value: span });
chooser.querySelector("select").addEventListener("change", (event) => location.assign(screenAt("mail-statistics", { span: event.target.value })));

const accounts = area(async () => {
  const rows = (await whm("emailtrack_user_stats", { starttime: start })).data.records;
  const most = Math.max(...rows.map((r) => r.SENDCOUNT), 0);
  return table(
    {
      name: t("server.mail-statistics.accounts"),
      rows,
      empty: empty(t("server.mail-statistics.nobody")),
      find: t("server.accounts.find"),
      columns: [
        { name: t("server.accounts.user"), value: (r) => r.USER, show: (r) => code(r.USER) },
        { name: t("server.accounts.domain"), value: (r) => r.PRIMARY_DOMAIN },
        { name: t("server.mail-statistics.messages"), value: (r) => r.SENDCOUNT, show: (r) => [number(r.SENDCOUNT), bar(r.SENDCOUNT, most)], number: true },
        { name: t("deliveries.success"), value: (r) => r.SUCCESSCOUNT, show: (r) => number(r.SUCCESSCOUNT), number: true },
        { name: t("deliveries.defer"), value: (r) => r.DEFERCOUNT, show: (r) => number(r.DEFERCOUNT), number: true },
        { name: t("deliveries.failure"), value: (r) => r.FAILCOUNT, show: (r) => number(r.FAILCOUNT), number: true },
        { name: t("server.mail-statistics.data"), value: (r) => r.TOTALSIZE, show: (r) => bytes(r.TOTALSIZE), number: true },
      ],
      actions: (r) => [
        button(t("server.mail-statistics.senders"), () => senders(r.USER), { about: r.USER }),
        link(t("server.mail-statistics.deliveries"), screenAt("mail-delivery", { user: r.USER, span }), r.USER),
      ],
    },
    views.accounts,
  );
});

function senders(user) {
  const content = area(async () => {
    const { payload } = (await whm("get_unique_recipient_count_per_sender_for_user", { user, start_time: start, end_time: since(0) })).data;
    return payload.length
      ? el("ul", { class: "plain" }, payload.map((s) => el("li", {}, code(s.sender), ` ${many("server.mail-statistics.recipients", s.unique_recipient_count)}`)))
      : empty(t("server.mail-statistics.nobody"));
  });
  showDialog({ title: t("server.mail-statistics.senderstitle", { user }), content });
}

/** Names with their messages, largest first. */
function ranking(title, rows) {
  const most = Math.max(...rows.map((r) => r.messages), 0);
  return section(title, {}, table({
    name: title,
    rows,
    empty: empty(t("server.mail-statistics.nothing")),
    columns: [
      { name: t("server.mail-statistics.what"), value: (r) => r.name, show: (r) => code(r.name), wide: true },
      { name: t("server.mail-statistics.messages"), value: (r) => r.messages, show: (r) => [number(r.messages), bar(r.messages, most)], number: true },
      { name: t("server.mail-statistics.data"), value: (r) => r.bytes, show: (r) => bytes(r.bytes), number: true },
    ],
  }, memory({ sort: 1, down: true })));
}

function reasons(title, rows) {
  return section(title, {}, table({
    name: title,
    rows,
    empty: empty(t("server.mail-statistics.nothing")),
    columns: [
      { name: t("deliveries.message"), value: (r) => r.message, wide: true },
      { name: t("server.mail-statistics.times"), value: (r) => r.count, show: (r) => number(r.count), number: true },
    ],
  }, memory({ sort: 1, down: true })));
}

const summary = () => area(async () => {
  const s = (await whm("panelkeel_mail_summary", { starttime: start })).data;
  const busiest = Math.max(...s.hours.map((h) => h.received + h.delivered), 0);
  const seconds = (n) => (n < 3600 ? many("server.mail-statistics.minutes", n / 60) : many("server.mail-statistics.hours", n / 3600));
  return [
    measures(
      measure(t("server.mail-statistics.accepted"), number(s.messages), el("p", { class: "hint" }, bytes(s.bytes))),
      measure(t("deliveries.success"), number(s.delivered)),
      measure(t("deliveries.defer"), number(s.deferred)),
      measure(t("deliveries.failure"), number(s.failed)),
      measure(t("server.mail-statistics.refused"), number(s.refused), el("p", { class: "hint" }, t("server.mail-statistics.refusedabout"))),
    ),
    ranking(t("server.mail-statistics.transports"), s.transports),
    section(t("server.mail-statistics.byhour"), {}, table({
      name: t("server.mail-statistics.byhour"),
      rows: s.hours.map((h, hour) => ({ ...h, hour })),
      empty: empty(t("server.mail-statistics.nothing")),
      columns: [
        { name: t("server.mail-statistics.hour"), value: (h) => h.hour, show: (h) => `${String(h.hour).padStart(2, "0")}:00` },
        { name: t("server.mail-statistics.accepted"), value: (h) => h.received, show: (h) => number(h.received), number: true },
        { name: t("deliveries.success"), value: (h) => h.delivered, show: (h) => [number(h.delivered), bar(h.received + h.delivered, busiest)], number: true },
      ],
    })),
    section(t("server.mail-statistics.waiting"), { about: t("server.mail-statistics.waitingabout") },
      facts(s.waiting.map((w) => [w.most ? t("server.mail-statistics.upto", { time: seconds(w.most) }) : t("server.mail-statistics.longer"), number(w.messages)]))),
    ranking(t("server.mail-statistics.topsenders"), s.senders),
    ranking(t("server.mail-statistics.hosts"), s.sending_hosts),
    ranking(t("server.mail-statistics.destinations"), s.destinations),
    reasons(t("server.mail-statistics.refusals"), s.refusals),
    reasons(t("server.mail-statistics.errors"), s.errors),
  ];
});

show(
  chooser,
  section(t("server.mail-statistics.accounts"), { about: t("server.mail-statistics.accountsabout") }, accounts),
  // About the whole server, so not for resellers.
  may("all") && summary(),
);
