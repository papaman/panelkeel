import { badge, button, code, el, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { dayOf, showLog } from "../shared/backups.js";

const views = { backups: memory({ sort: 1, down: true }), queue: memory({ sort: 2, down: true }) };
let timer;
let busy = false;

const log = (id, user) => showLog("fetch_transfer_session_log", { transfer_session_id: id, logfile: "master.log" }, t("server.backup-restore.logtitle", { user }));

const backups = area(async () => {
  const [all, sent, places, accounts] = await Promise.all([
    whm("backup_set_list_combined"),
    whm("backup_list_transported"),
    whm("backup_destination_list"),
    whm("listaccts", { want: "user" }),
  ]);
  const names = Object.fromEntries(places.data.destination_list.map((d) => [d.id, d.name]));
  const there = new Set(accounts.data.acct.map((a) => a.user));
  const local = Object.entries(all.data.backup_set).flatMap(([user, sets]) =>
    sets.filter((s) => s.where === "local").map((s) => ({ user, date: s.when, from: "local", name: t("server.backup-restore.thisserver") })));
  const away = Object.entries(sent.data.remote_backups).flatMap(([id, users]) =>
    Object.entries(users).flatMap(([user, dates]) => dates.map((date) => ({ user, date, from: id, name: names[id] ?? id }))));
  return section(
    t("server.backup-restore.backups"),
    { about: t("server.backup-restore.backupsabout") },
    table(
      {
        name: t("server.backup-restore.backups"),
        rows: [...local, ...away],
        empty: empty(t("server.backup-restore.none")),
        find: t("server.accounts.find"),
        columns: [
          { name: t("frame.user"), value: (b) => b.user, show: (b) => code(b.user) },
          { name: t("server.backup-restore.date"), value: (b) => b.date, show: (b) => dayOf(b.date) },
          { name: t("server.backup-restore.where"), value: (b) => b.name },
          { name: t("server.backup-restore.account"), value: (b) => t(there.has(b.user) ? "server.backup-restore.there" : "server.backup-restore.gone") },
        ],
        actions: (b) => button(t("server.backup-restore.restore"), () => restore(b, there.has(b.user)), { about: `${b.user} ${b.date}`, kind: "danger" }),
      },
      views.backups,
    ),
  );
});

function restore({ user, date, from }, exists) {
  ask({
    title: t("server.backup-restore.restoretitle", { user }),
    text: t(exists ? "server.backup-restore.overwrites" : "server.backup-restore.creates"),
    fields: [
      { name: "mail_config", label: t("server.backup-restore.mail"), kind: "checkbox", value: true },
      { name: "mysql", label: t("server.backup-restore.databases"), kind: "checkbox", value: true },
      { name: "subdomains", label: t("server.backup-restore.subdomains"), kind: "checkbox", value: true },
    ],
    submit: t("server.backup-restore.restore"),
    danger: true,
    run: async (parts) => {
      const flags = Object.fromEntries(Object.entries(parts).map(([k, v]) => [k, v ? 1 : 0]));
      await whm("restore_queue_add_task", { user, restore_point: date, destid: from, ...flags });
      await whm("restore_queue_activate");
      say(t("server.backup-restore.queued", { user }));
      return queue.reload;
    },
  });
}

const file = section(
  t("server.backup-restore.file"),
  { about: t("server.backup-restore.fileabout") },
  form({
    fields: [
      { name: "cpmovepath", label: t("server.backup-restore.path"), kind: "code", required: true, hint: t("server.backup-restore.pathhint") },
      { name: "username", label: t("server.backup-restore.newname"), kind: "code", hint: t("server.backup-restore.newnamehint") },
      { name: "restricted", label: t("server.backup-restore.restricted"), kind: "checkbox", value: true, hint: t("server.backup-restore.restrictedhint") },
      { name: "overwrite", label: t("server.backup-restore.overwrite"), kind: "checkbox" },
    ],
    submit: t("server.backup-restore.restore"),
    run: async ({ cpmovepath, username, restricted, overwrite }) => {
      const { data } = await whm("start_local_cpmove_restore", { cpmovepath, username, restricted: restricted ? 1 : 0, overwrite: overwrite ? 1 : 0 });
      await log(data.transfer_session_id, username || cpmovepath);
    },
  }),
);

const queue = area(async () => {
  clearTimeout(timer);
  const [pending, active, done] = await Promise.all(["pending", "active", "completed"].map((s) => whm(`restore_queue_list_${s}`)));
  const open = [...active.data.restore_job.map((j) => ({ ...j, state: "running" })), ...pending.data.restore_job.map((j) => ({ ...j, state: "pending" }))];
  if (open.length > 0) timer = setTimeout(() => queue.reload(), 3000);
  // Now an account exists that did not before.
  if (busy && open.length === 0) backups.reload();
  busy = open.length > 0;
  const states = {
    running: ["info", t("server.backup-restore.running")],
    pending: ["info", t("server.backup-restore.pending")],
    0: ["bad", t("server.backup-restore.failed")],
    1: ["good", t("server.backup-restore.good")],
    2: ["warn", t("server.backup-restore.gaps")],
  };
  const ended = done.data.restore_job.map((j) => ({ ...j.restore_job, state: j.status_info.result, info: j.status_info }));
  return section(
    t("server.backup-restore.queue"),
    { actions: ended.length > 0 && button(t("server.backup-restore.clear"), clear) },
    table(
      {
        name: t("server.backup-restore.queue"),
        rows: [...open, ...ended],
        empty: empty(t("server.backup-restore.noqueue")),
        columns: [
          { name: t("frame.user"), value: (j) => j.user, show: (j) => code(j.user) },
          { name: t("server.backup-restore.date"), value: (j) => j.restore_point, show: (j) => dayOf(j.restore_point) },
          { name: t("server.backup-restore.ended"), value: (j) => Number(j.info?.finished ?? Infinity), show: (j) => (j.info ? timeOf(Number(j.info.finished)) : "") },
          {
            name: t("server.backup-restore.result"),
            value: (j) => states[j.state][1],
            show: (j) => el("div", {}, badge(...states[j.state]), (j.info?.warnings ?? []).slice(0, 3).map((w) => el("p", { class: "hint" }, w))),
            wide: true,
          },
        ],
        actions: (j) => (j.info ? button(t("server.backup-restore.log"), () => log(j.info.transfer_session_id, j.user), { about: j.user }) : null),
      },
      views.queue,
    ),
  );
});

async function clear() {
  try {
    await whm("restore_queue_clear_all_completed_tasks");
  } catch (error) {
    say(error.message, "bad");
  }
  await queue.reload();
}

show(backups, queue, file);
