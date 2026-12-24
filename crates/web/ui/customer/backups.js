import { badge, button, bytes, code, el, link, may, note, t, timeOf } from "../kit/dom.js";
import { uapi, uapiWithNotes } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { download } from "../shared/backups.js";
import { lostFiles } from "../shared/lost-files.js";

const view = memory({ sort: 2, down: true });
let timer;

/** Whoever manages only databases for the account gets only those: every other part holds passwords and keys. */
const me = await uapi("PanelKeelTeam/get_me");
const onlyDatabases = me !== null && !me.info.roles.some((r) => ["admin", "web"].includes(r));

// ---- full backups ----

const full = area(async () => {
  clearTimeout(timer);
  const [{ data: now, notes }, list] = await Promise.all([uapiWithNotes("BackupInfo/progress"), uapi("BackupInfo/list")]);
  if (now.state === "inprogress") timer = setTimeout(() => full.reload(), 3000);
  return section(
    t("customer.backups.full"),
    {
      about: t("customer.backups.fullabout"),
      actions: now.state === "inprogress" ? null : button(t("customer.backups.make"), make, { kind: "main" }),
    },
    now.state === "inprogress" &&
      note("info", el("p", { role: "status" }, t("customer.backups.running", { percent: Math.floor(now.estimatedPercent) }))),
    notes.length > 0 && note("bad", ...notes.map((n) => el("p", {}, n))),
    table(
      {
        name: t("customer.backups.full"),
        rows: list,
        empty: empty(t("customer.backups.nofull")),
        columns: [
          { name: t("customer.backups.file"), value: (b) => b.name, show: (b) => code(b.name), wide: true },
          { name: t("customer.backups.size"), value: (b) => b.sizeBytes, show: (b) => bytes(b.sizeBytes), number: true },
          { name: t("customer.backups.made"), value: (b) => b.mtime, show: (b) => timeOf(b.mtime) },
          {
            name: t("customer.backups.state"),
            value: (b) => t(b.status === "ready" ? "customer.backups.ready" : "customer.backups.writing"),
            show: (b) => (b.status === "ready" ? badge("good", t("customer.backups.ready")) : badge("info", t("customer.backups.writing"))),
          },
        ],
        actions: (b) =>
          b.status === "ready" && [
            link(t("customer.backups.download"), download("archive", b.name), b.name),
            button(t("customer.backups.putback"), () => putBack("files", b.name), { about: b.name }),
          ],
      },
      view,
    ),
  );
});

function make() {
  ask({
    title: t("customer.backups.make"),
    text: t("customer.backups.maketext"),
    fields: [
      {
        name: "where",
        label: t("customer.backups.where"),
        kind: "select",
        options: [["home", t("customer.backups.tohome")], ["ftp", t("customer.backups.toftp")], ["ssh", t("customer.backups.tossh")]],
      },
      { name: "host", label: t("customer.backups.host"), kind: "code", hint: t("customer.backups.awayhint") },
      { name: "username", label: t("customer.backups.user"), kind: "code" },
      { name: "password", label: t("kit.password"), kind: "password", autocomplete: "new-password" },
      { name: "directory", label: t("customer.backups.folder"), kind: "code" },
      { name: "home", label: t("customer.backups.withfiles"), kind: "checkbox", value: true },
      { name: "email", label: t("customer.backups.email"), kind: "email" },
    ],
    submit: t("customer.backups.start"),
    run: async ({ where, host, username, password, directory, home, email }) => {
      const shared = { homedir: home ? "include" : "skip", email };
      const calls = { home: "Backup/fullbackup_to_homedir", ftp: "Backup/fullbackup_to_ftp", ssh: "Backup/fullbackup_to_scp_with_password" };
      if (where === "home" && (host || username)) throw new Error(t("customer.backups.nohost"));
      await uapi(calls[where], where === "home" ? shared : { ...shared, host, username, password, directory });
      say(t("customer.backups.started"));
      return full.reload;
    },
  });
}

// ---- parts ----

const KINDS = {
  files: ["Backup/restore_files", t("customer.backups.files")],
  databases: ["Backup/restore_databases", t("customer.backups.database")],
  forwarders: ["Backup/restore_email_forwarders", t("customer.backups.forwarders")],
  filters: ["Backup/restore_email_filters", t("customer.backups.filters")],
};

/** Shows each thing that happened, because a part can be left out. */
function outcome(messages) {
  showDialog({ title: t("customer.backups.done"), content: el("ul", {}, messages.map((m) => el("li", {}, m))) });
}

function putBack(kind, backup) {
  ask({
    title: t("customer.backups.putbacktitle"),
    text: t("customer.backups.overwrites"),
    fields: [{ name: "directory", label: t("customer.backups.into"), kind: "code", hint: t("customer.backups.intohint") }],
    submit: t("customer.backups.putback"),
    danger: true,
    run: async ({ directory }) => {
      const { messages } = await uapi(KINDS[kind][0], { backup, directory });
      return () => outcome(messages);
    },
  });
}

const parts = area(async () => {
  const [databases, forwarders] = await Promise.all([
    may("mysql") ? uapi("Mysql/list_databases") : [],
    may("forwarders") && !onlyDatabases ? uapi("Email/list_forwarders_backups") : [],
  ]);
  const kinds = Object.entries(KINDS).filter(([k]) => !onlyDatabases || k === "databases");
  const list = (items) => el("ul", { class: "plain" }, items.map((i) => el("li", {}, i)));
  return [
    section(
      t("customer.backups.parts"),
      { about: t("customer.backups.partsabout") },
      list([
        ...(onlyDatabases ? [] : [link(t("customer.backups.allfiles"), download("home"))]),
        ...databases.map((d) => link(t("customer.backups.onedatabase", { name: d.database }), download("database", d.database))),
        ...forwarders.map((f) => link(t("customer.backups.forwardersof", { domain: f.domain }), download("forwarders", f.domain))),
        ...(onlyDatabases ? [] : [link(t("customer.backups.allfilters"), download("filters"))]),
      ]),
    ),
    section(
      t("customer.backups.restore"),
      { about: t("customer.backups.restoreabout") },
      form({
        fields: [
          { name: "kind", label: t("customer.backups.what"), kind: "select", options: kinds.map(([k, [, text]]) => [k, text]) },
          { name: "backup", label: t("customer.backups.path"), kind: "code", required: true, hint: t("customer.backups.pathhint") },
        ],
        submit: t("customer.backups.putback"),
        run: async ({ kind, backup }) => {
          if (kind === "files") return putBack(kind, backup);
          const { messages } = await uapi(KINDS[kind][0], { backup });
          outcome(messages);
        },
      }),
    ),
  ];
});

show(...(onlyDatabases ? [parts] : [full, parts, lostFiles({ call: uapi })]));
