import { badge, button, code, el, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { dayOf } from "../shared/backups.js";

const views = { places: memory(), sent: memory({ sort: 0, down: true }) };
const TYPES = {
  Local: t("server.backup-destinations.local"),
  FTP: t("server.backup-destinations.ftp"),
  SFTP: t("server.backup-destinations.sftp"),
  WebDAV: t("server.backup-destinations.webdav"),
  AmazonS3: t("server.backup-destinations.amazon"),
  S3Compatible: t("server.backup-destinations.s3"),
  Custom: t("server.backup-destinations.custom"),
};

/** The fields of each type, by the names of the API. */
function fieldsOf(type, d) {
  const old = d ?? {};
  const line = (name, label, more = {}) => ({ name, label, kind: "code", value: old[name] === undefined ? "" : String(old[name]), ...more });
  const secret = (label) => ({ name: "password", label, kind: "password", autocomplete: "new-password", required: !d, hint: d && t("server.backup-destinations.keepsecret") });
  const host = line("host", t("server.backup-destinations.host"), { required: true });
  const port = { ...line("port", t("server.backup-destinations.port")), kind: "number", min: 1, max: 65535 };
  const user = line("username", t("server.backup-destinations.user"), { required: true });
  const folder = line("path", t("server.backup-destinations.folder"));
  const password = secret(t("kit.password"));
  const s3 = [
    line("bucket", t("server.backup-destinations.bucket"), { required: true }),
    line("aws_access_key_id", t("server.backup-destinations.keyid"), { required: true }),
    secret(t("server.backup-destinations.secret")),
    line("folder", t("server.backup-destinations.folder")),
  ];
  return {
    Local: [{ ...folder, required: true }],
    FTP: [host, port, user, password, folder, { name: "passive", label: t("server.backup-destinations.passive"), kind: "checkbox", value: old.passive !== 0 }],
    SFTP: [
      host,
      port,
      user,
      { name: "authtype", label: t("server.backup-destinations.login"), kind: "select", value: old.authtype, options: [["password", t("kit.password")], ["key", t("server.backup-destinations.key")]] },
      { ...password, required: false },
      line("privatekey", t("server.backup-destinations.keyfile"), { hint: t("server.backup-destinations.keyfilehint") }),
      { name: "passphrase", label: t("server.backup-destinations.passphrase"), kind: "password", autocomplete: "new-password" },
      folder,
    ],
    WebDAV: [host, port, { name: "ssl", label: t("server.backup-destinations.tls"), kind: "checkbox", value: old.ssl !== 0 }, user, password, folder],
    AmazonS3: s3,
    S3Compatible: [host, ...s3],
    Custom: [
      line("script", t("server.backup-destinations.script"), { required: true, hint: t("server.backup-destinations.scripthint") }),
      { ...host, required: false },
      { ...user, required: false },
      { ...password, required: false },
      folder,
    ],
  }[type];
}

function edit(type, d) {
  ask({
    title: d ? t("server.backup-destinations.edittitle", { name: d.name }) : t("server.backup-destinations.addtitle", { type: TYPES[type] }),
    fields: [
      { name: "name", label: t("server.backup-destinations.title"), required: true, most: 255, value: d?.name },
      ...fieldsOf(type, d),
      type !== "Local" && { name: "timeout", label: t("server.backup-destinations.timeout"), kind: "number", required: true, min: 30, max: 300, value: d?.timeout ?? 30 },
      { name: "enabled", label: t("server.backup-destinations.use"), kind: "checkbox", value: !d?.disabled },
    ].filter(Boolean),
    submit: t("server.backup-destinations.save"),
    run: async ({ enabled, ...values }) => {
      const sent = { type, disabled: enabled ? 0 : 1, ...values };
      for (const flag of ["passive", "ssl"]) if (flag in sent) sent[flag] = sent[flag] ? 1 : 0;
      if (d) await whm("backup_destination_set", { id: d.id, ...sent });
      else await whm("backup_destination_add", sent);
      say(t("server.backup-destinations.saved", { name: values.name }));
      return everything.reload;
    },
  });
}

function add() {
  ask({
    title: t("server.backup-destinations.add"),
    fields: [{ name: "type", label: t("server.backup-destinations.type"), kind: "select", options: Object.entries(TYPES) }],
    submit: t("server.backup-destinations.continue"),
    run: async ({ type }) => () => edit(type),
  });
}

function check(d) {
  ask({
    title: t("server.backup-destinations.checktitle", { name: d.name }),
    text: t("server.backup-destinations.checktext"),
    submit: t("server.backup-destinations.check"),
    run: async () => {
      await whm("backup_destination_validate", { id: d.id, disableonfail: 0 });
      say(t("server.backup-destinations.works", { name: d.name }));
      return everything.reload;
    },
  });
}

function remove(d) {
  ask({
    title: t("server.backup-destinations.removetitle", { name: d.name }),
    text: t("server.backup-destinations.removetext"),
    submit: t("server.backup-destinations.remove"),
    danger: true,
    run: async () => {
      await whm("backup_destination_delete", { id: d.id });
      say(t("server.backup-destinations.removed", { name: d.name }));
      return everything.reload;
    },
  });
}

const state = (d) =>
  d.disabled
    ? el("div", {}, badge("warn", t("server.backup-destinations.off")), d.disable_reason && el("p", { class: "hint" }, d.disable_reason))
    : badge("good", t("server.backup-destinations.on"));

const everything = area(async () => {
  const [places, sent] = await Promise.all([whm("backup_destination_list"), whm("backup_get_transport_status")]);
  const stages = {
    completed: badge("good", t("server.backup-destinations.completed")),
    failed: badge("bad", t("server.backup-destinations.failed")),
    pending: badge("info", t("server.backup-destinations.pending")),
    running: badge("info", t("server.backup-destinations.running")),
  };
  return [
    section(
      t("server.backup-destinations.places"),
      { about: t("server.backup-destinations.placesabout"), actions: button(t("server.backup-destinations.add"), add, { kind: "main" }) },
      table(
        {
          name: t("server.backup-destinations.places"),
          rows: places.data.destination_list,
          empty: empty(t("server.backup-destinations.none")),
          columns: [
            { name: t("server.backup-destinations.title"), value: (d) => d.name },
            { name: t("server.backup-destinations.type"), value: (d) => TYPES[d.type] },
            { name: t("server.backup-destinations.where"), value: (d) => [d.host ?? d.bucket, d.path ?? d.folder].filter(Boolean).join(" "), show: (d) => [d.host ?? d.bucket, d.path ?? d.folder].filter(Boolean).map((x) => el("div", {}, code(x))), wide: true },
            { name: t("server.backup-destinations.state"), value: (d) => t(d.disabled ? "server.backup-destinations.off" : "server.backup-destinations.on"), show: state },
          ],
          actions: (d) => [
            button(t("server.backup-destinations.check"), () => check(d), { about: d.name }),
            button(t("server.backup-destinations.edit"), () => edit(d.type, d), { about: d.name }),
            button(t("server.backup-destinations.remove"), () => remove(d), { about: d.name, kind: "danger" }),
          ],
        },
        views.places,
      ),
    ),
    section(
      t("server.backup-destinations.sent"),
      {},
      table(
        {
          name: t("server.backup-destinations.sent"),
          rows: sent.data.transport_status,
          empty: empty(t("server.backup-destinations.nothingsent")),
          find: t("server.backup-destinations.find"),
          columns: [
            { name: t("server.backup-destinations.date"), value: (s) => s.date, show: (s) => dayOf(s.date) },
            { name: t("frame.user"), value: (s) => s.user, show: (s) => code(s.user) },
            { name: t("server.backup-destinations.to"), value: (s) => s.transport },
            { name: t("server.backup-destinations.state"), value: (s) => stages[s.status].textContent, show: (s) => stages[s.status].cloneNode(true) },
          ],
        },
        views.sent,
      ),
    ),
  ];
});

show(everything);
