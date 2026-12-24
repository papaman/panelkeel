import { badge, button, bytes, code, el, link, note, t, timeOf } from "../kit/dom.js";
import { SignedOut, uapi } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { download } from "../shared/backups.js";
import { picker } from "../shared/websites.js";

const words = {
  create: { doing: t("customer.website-backups.doing.create"), done: t("customer.website-backups.done.create"), failed: t("customer.website-backups.failed.create") },
  restore: { doing: t("customer.website-backups.doing.restore"), done: t("customer.website-backups.done.restore"), failed: t("customer.website-backups.failed.restore") },
  extract: { doing: t("customer.website-backups.doing.extract"), done: t("customer.website-backups.done.extract"), failed: t("customer.website-backups.failed.extract") },
};

// Websites and WordPress have different functions for the same work. The rest of the screen sees one form of both.
const website = (domain) => ({
  name: domain,
  about: t("customer.website-backups.websiteabout"),
  list: async () => (await uapi("WebsiteBackup/list_backups", { domain })).map((b) => ({ id: b.id, bytes: b.sizeBytes, made: b.createdMs / 1000, databases: b.databaseNames })),
  work: async () =>
    (await uapi("WebsiteBackup/list_operations", { domain })).map((o) => ({ id: o.operationId, kind: o.kind, active: true, step: o.subStatus, percent: o.progressPct })),
  ended: async (id) => {
    const o = await uapi("WebsiteBackup/operation_status", { operationId: id });
    return { failed: o.status === "failed", problem: o.error, warnings: o.warnings ?? [] };
  },
  create: ({ databases, email }) => uapi("WebsiteBackup/create_backup", { domain, database: databases, email }),
  restore: (id, { databases, clean }) => uapi("WebsiteBackup/restore_backup", { domain, id, clean: clean ? 1 : 0, restore_databases: databases ? 1 : 0 }),
  extract: (id, path) => uapi("WebsiteBackup/extract_backup", { domain, id, path }),
  remove: (id) => uapi("WebsiteBackup/delete_backup", { ids: [id] }),
  asksDatabases: true,
});

const wordpress = (s) => {
  const site = s.address.replace(/^https?:\/\//, "");
  const jobs = async () => (await uapi("PanelKeelWordPress/list_backup_jobs")).filter((j) => j.site === site);
  return {
    name: site,
    about: t("customer.website-backups.wordpressabout"),
    list: async () => (await uapi("PanelKeelWordPress/list_backups")).filter((b) => b.site === site),
    work: async () => (await jobs()).filter((j) => ["waiting", "running"].includes(j.state)).map((j) => ({ ...j, active: true })),
    ended: async (id) => {
      const j = (await jobs()).find((x) => x.id === id);
      return { failed: j?.state === "failed", problem: j?.problem, warnings: j?.warnings ?? [] };
    },
    create: () => uapi("WordPressBackup/start", { site }),
    stop: () => uapi("WordPressBackup/cancel", { site }),
    restore: (id, _, backup) => uapi("WordPressRestore/start", { site, backup_path: backup.path }),
    extract: (id, path) => uapi("PanelKeelWordPress/extract_backup", { id, path }),
    remove: (id) => uapi("PanelKeelWordPress/delete_backups", { ids: [id] }),
  };
};

const view = memory({ sort: 0, down: true });
let sites, chosen, everything;

show(area(async () => {
  const [names, found] = await Promise.all([
    uapi("DomainInfo/list_domains"),
    // The package may have backups without WordPress.
    uapi("PanelKeelWordPress/list_sites").catch(() => []),
  ]);
  sites = found.filter((s) => !s.installing);
  const domains = [names.main_domain, ...names.addon_domains, ...names.sub_domains];
  const all = new Map([...domains.map((d) => [d, website(d)]), ...sites.map((s) => [`wordpress:${s.id}`, wordpress(s)])]);
  const which = picker({
    name: "of",
    label: t("websites.website"),
    options: [...all].map(([key, s]) => [key, key.startsWith("wordpress:") ? t("customer.website-backups.wordpress", { site: s.name }) : s.name]),
    changed: () => {
      watched = [];
      draw();
      everything.reload();
      look();
    },
  });
  chosen = () => all.get(which.value());
  everything = area(list);
  look();
  return [which.box, work, everything];
}));

async function list() {
  const s = chosen();
  const rows = await s.list();
  return section(
    t("customer.website-backups.title", { site: s.name }),
    { about: s.about, actions: button(t("customer.website-backups.make"), () => make(s), { kind: "main" }) },
    table(
      {
        name: t("customer.website-backups.name"),
        rows,
        empty: empty(t("customer.website-backups.none")),
        columns: [
          { name: t("customer.website-backups.made"), value: (b) => b.made, show: (b) => timeOf(b.made) },
          { name: t("customer.website-backups.size"), value: (b) => b.bytes, show: (b) => bytes(b.bytes), number: true },
          { name: t("customer.website-backups.databases"), value: (b) => b.databases.join(", "), show: (b) => (b.databases.length ? b.databases.map((d) => el("div", {}, code(d))) : t("customer.website-backups.nodatabase")) },
        ],
        actions: (b) => [
          link(t("customer.website-backups.download"), download("site", b.id), b.id),
          button(t("customer.website-backups.restore"), () => restore(s, b), { about: b.id }),
          button(t("customer.website-backups.extract"), () => extract(s, b), { about: b.id }),
          button(t("customer.website-backups.delete"), () => remove(s, b), { about: b.id, kind: "danger" }),
        ],
      },
      view,
    ),
  );
}

// ---- work in progress ----

const work = el("div", { role: "status" });
let watched = [];
let timer;

function draw() {
  const line = (j) => {
    const far = j.percent === undefined || j.percent === null ? "" : t("customer.website-backups.percent", { percent: j.percent });
    const { stop } = chosen();
    return note(
      "info",
      el("p", {}, [words[j.kind].doing, far, j.step].filter(Boolean).join(" ")),
      stop && j.kind === "create" && button(t("jobs.cancel"), async () => {
        await stop().catch((error) => say(error.message, "bad"));
        await look();
      }),
    );
  };
  const text = JSON.stringify(watched);
  if (work.dataset.shown === text) return;
  work.dataset.shown = text;
  const had = work.contains(document.activeElement);
  work.replaceChildren(...watched.map(line));
  if (had) work.querySelector("button")?.focus({ preventScroll: true });
}

/** Says how each piece of work ended, with what was left out or changed. */
async function report(s, job) {
  const { failed, problem, warnings } = await s.ended(job.id);
  const title = words[job.kind][failed ? "failed" : "done"];
  const lines = [...new Set([problem, ...warnings].filter(Boolean))];
  if (lines.length === 0) return say(title, failed ? "bad" : "good");
  showDialog({ title, content: [badge(failed ? "bad" : "warn", t(failed ? "jobs.failed" : "customer.website-backups.withnotes")), el("ul", {}, lines.map((l) => el("li", {}, l)))] });
}

/** Looks at the work of the chosen website until none is left. */
async function look() {
  clearTimeout(timer);
  const s = chosen();
  try {
    const now = await s.work();
    if (s !== chosen()) return;
    const over = watched.filter((j) => !now.some((n) => n.id === j.id));
    watched = now;
    draw();
    for (const job of over) await report(s, job);
    if (over.length) await everything.reload();
  } catch (error) {
    if (error instanceof SignedOut) return;
    // The next look may succeed.
  }
  if (watched.length) timer = setTimeout(look, 2000);
}

/** Work that ends before the first look is reported too. */
async function begun(answer, kind) {
  const id = answer?.operationId ?? answer?.job;
  if (id) watched = [...watched, { id, kind, active: true }];
  await look();
}

// ---- actions ----

async function make(s) {
  if (!s.asksDatabases) {
    try {
      await begun(await s.create({}), "create");
    } catch (error) {
      say(error.message, "bad");
    }
    return;
  }
  const databases = (await uapi("Mysql/list_databases").catch(() => [])).map((d) => d.database);
  // The databases of WordPress sites here are known. Which others belong to the website, only its owner knows.
  const own = new Set(sites.filter((x) => x.domain === s.name).map((x) => x.database));
  ask({
    title: t("customer.website-backups.maketitle", { site: s.name }),
    text: t(databases.length ? "customer.website-backups.maketext" : "customer.website-backups.maketextfiles"),
    fields: [
      ...databases.map((d, i) => ({ name: `database${i}`, label: t("customer.website-backups.withdatabase", { name: d }), kind: "checkbox", value: own.has(d) })),
      { name: "email", label: t("customer.website-backups.email"), kind: "email" },
    ],
    submit: t("customer.website-backups.start"),
    run: async (values) => {
      const answer = await s.create({ databases: databases.filter((_, i) => values[`database${i}`]), email: values.email });
      return () => begun(answer, "create");
    },
  });
}

function restore(s, b) {
  ask({
    title: t("customer.website-backups.restoretitle", { site: s.name }),
    text: t(s.asksDatabases ? "customer.website-backups.restoretext" : "customer.website-backups.restorewordpress"),
    fields: s.asksDatabases ? [
      b.databases.length > 0 && { name: "databases", label: t("customer.website-backups.restoredatabases", { names: b.databases.join(", ") }), kind: "checkbox", value: true },
      { name: "clean", label: t("customer.website-backups.clean"), kind: "checkbox", hint: t("customer.website-backups.cleanhint") },
    ] : [],
    submit: t("customer.website-backups.restore"),
    danger: true,
    run: async (values) => {
      const answer = await s.restore(b.id, values, b);
      return () => begun(answer, "restore");
    },
  });
}

function extract(s, b) {
  ask({
    title: t("customer.website-backups.extracttitle"),
    text: t("customer.website-backups.extracttext"),
    fields: [{ name: "path", label: t("customer.website-backups.folder"), kind: "code", required: true, hint: t("customer.website-backups.folderhint") }],
    submit: t("customer.website-backups.extract"),
    run: async ({ path }) => {
      const answer = await s.extract(b.id, path);
      return () => begun(answer, "extract");
    },
  });
}

function remove(s, b) {
  ask({
    title: t("customer.website-backups.deletetitle"),
    text: t("customer.website-backups.deletetext"),
    submit: t("customer.website-backups.delete"),
    danger: true,
    run: async () => {
      const [done] = await s.remove(b.id);
      if (!done.ok) throw new Error(done.error);
      say(t("customer.website-backups.deleted"));
      return everything.reload;
    },
  });
}
