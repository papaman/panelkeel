import { badge, bytes, button, code, el, facts, may, t, timeOf } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { picker } from "../shared/websites.js";

const views = { visitors: memory({ down: true }), errors: memory({ down: true }) };
const state = (code) => (code >= 500 ? "bad" : code >= 400 ? "warn" : "good");

const websites = area(async () => {
  const names = (await uapi("LangPHP/php_get_vhost_versions")).map((w) => w.vhost);
  const where = picker({ name: "website", label: t("websites.website"), options: names, changed: () => {
    visitors.reload();
    errors.reload();
  } });
  const domain = () => where.value();
  const again = (box) => button(t("customer.logs.refresh"), () => box.reload());

  const visitors = area(async () =>
    table(
      {
        name: t("customer.logs.visitors"),
        rows: await uapi("PanelKeel/last_visitors", { domain: domain() }),
        empty: empty(t("customer.logs.novisitors")),
        find: t("customer.logs.findvisitor"),
        columns: [
          { name: t("customer.logs.time"), value: (v) => v.time, show: (v) => timeOf(v.time) },
          { name: t("customer.logs.address"), value: (v) => v.ip, show: (v) => code(v.ip) },
          { name: t("customer.logs.page"), value: (v) => `${v.method} ${v.path}`, show: (v) => code(`${v.method} ${v.path}`), wide: true },
          { name: t("customer.logs.answer"), value: (v) => v.status, show: (v) => badge(state(v.status), String(v.status)) },
        ],
        actions: (v) => button(t("customer.logs.details"), () => details(v), { about: `${v.ip} ${v.path}` }),
      },
      views.visitors,
    ),
  );

  const errors = area(async () => {
    const [lines, files] = await Promise.all([
      uapi("Stats/get_site_errors", { domain: domain(), log: "error", maxlines: 300 }),
      uapi("LogManager/list_error_logs", { domain: domain() }),
    ]);
    const found = files.filter((f) => !f.error);
    return [
      table(
        {
          name: t("customer.logs.errors"),
          rows: lines.map((line, at) => ({ ...line, at })),
          empty: empty(t("customer.logs.noerrors")),
          find: t("customer.logs.finderror"),
          columns: [
            { name: t("customer.logs.message"), value: (e) => e.entry, sort: (e) => e.at, show: (e) => [e.date > 0 && el("p", { class: "hint" }, timeOf(e.date)), code(e.entry)].filter(Boolean), wide: true },
          ],
        },
        views.errors,
      ),
      found.length > 0 && el("h3", {}, t("customer.logs.files")),
      found.length > 0 && table({
        name: t("customer.logs.files"),
        rows: found,
        columns: [
          { name: t("customer.logs.file"), value: (f) => f.path, show: (f) => code(f.path), wide: true },
          { name: t("customer.logs.size"), value: (f) => f.size, show: (f) => bytes(f.size), number: true },
          { name: t("customer.logs.changed"), value: (f) => f.mtime, show: (f) => timeOf(f.mtime) },
        ],
        actions: (f) => button(t("customer.logs.read"), () => read(f), { about: f.path }),
      }),
    ];
  });

  async function read(f) {
    try {
      const file = await uapi("LogManager/view_error_log", { domain: domain(), file_id: f.file_id, limit: 200 });
      const text = file.log_content.join("\n");
      showDialog({ title: f.path, content: [el("p", {}, t("customer.logs.lastlines")), el("pre", { tabindex: "0", "aria-label": f.path }, text)] });
    } catch (error) {
      say(error.message, "bad");
    }
  }

  return [
    where.box,
    may("lastvisits") && section(t("customer.logs.visitors"), { about: t("customer.logs.visitorsabout"), actions: again(visitors) }, visitors),
    may("errlog") && section(t("customer.logs.errors"), { about: t("customer.logs.errorsabout"), actions: again(errors) }, errors),
  ];
});

function details(v) {
  showDialog({
    title: t("customer.logs.details"),
    content: facts([
      [t("customer.logs.time"), timeOf(v.time)],
      [t("customer.logs.address"), code(v.ip)],
      [t("customer.logs.page"), code(`${v.method} ${v.path} ${v.protocol}`)],
      [t("customer.logs.answer"), String(v.status)],
      [t("customer.logs.size"), bytes(v.bytes)],
      [t("customer.logs.encrypted"), t(v.https ? "kit.yes" : "kit.no")],
      v.referrer && [t("customer.logs.referrer"), code(v.referrer)],
      v.agent && [t("customer.logs.agent"), code(v.agent)],
    ]),
  });
}

const archives = area(async () => {
  const [settings, files] = await Promise.all([uapi("LogManager/get_settings"), uapi("LogManager/list_archives")]);
  const days = settings.retention_days;
  return [
    facts([
      [t("customer.logs.archiving"), settings.archive_logs ? badge("good", t("websites.on")) : badge("info", t("websites.off"))],
      [t("customer.logs.keep"), days ? t("customer.logs.days", { days }) : t("customer.logs.forever")],
      [t("customer.logs.onlymonth"), t(settings.prune_archive ? "kit.yes" : "kit.no")],
    ]),
    el("div", { class: "row" }, button(t("customer.logs.change"), () => change(settings))),
    files.length > 0 && table({
      name: t("customer.logs.archives"),
      rows: files,
      columns: [
        { name: t("customer.logs.file"), value: (f) => f.file, show: (f) => code(f.path), wide: true },
        { name: t("customer.logs.changed"), value: (f) => f.mtime, show: (f) => timeOf(f.mtime) },
      ],
      actions: (f) => button(t("customer.logs.delete"), () => remove(f.file), { about: f.file, kind: "danger" }),
    }),
  ];
});

function change(now) {
  ask({
    title: t("customer.logs.change"),
    fields: [
      { name: "archive", label: t("customer.logs.archive"), kind: "checkbox", value: Boolean(now.archive_logs), hint: t("customer.logs.archivehint") },
      { name: "prune", label: t("customer.logs.onlymonth"), kind: "checkbox", value: Boolean(now.prune_archive), hint: t("customer.logs.onlymonthhint") },
      { name: "days", label: t("customer.logs.keepdays"), kind: "number", min: 0, max: 3650, value: now.using_default ? "" : now.retention_days, hint: t("customer.logs.keephint") },
    ],
    submit: t("websites.save"),
    run: async ({ archive, prune, days }) => {
      await uapi("LogManager/set_settings", { archive_logs: archive ? 1 : 0, prune_archive: prune ? 1 : 0, retention_days: days === "" ? -1 : days });
      say(t("customer.logs.archivesaved"));
      return archives.reload;
    },
  });
}

function remove(file) {
  ask({
    title: t("customer.logs.deletetitle", { file }),
    text: t("customer.logs.deletetext"),
    submit: t("customer.logs.delete"),
    danger: true,
    run: async () => {
      await uapi("LogManager/delete_archive", { file });
      say(t("customer.logs.deleted", { file }));
      return archives.reload;
    },
  });
}

show(may("lastvisits", "errlog") && websites, may("rawlog") && section(t("customer.logs.archives"), { about: t("customer.logs.archivesabout") }, archives));
