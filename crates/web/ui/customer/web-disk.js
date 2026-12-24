import { badge, button, code, el, facts, t } from "../kit/dom.js";
import { uapi, uapiWithNotes } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
let domains = [];

const everything = area(async () => {
  const [logins, own, names] = await Promise.all([uapi("WebDisk/list_users"), uapi("Passwd/has_digest_auth"), uapi("DomainInfo/list_domains")]);
  domains = [names.main_domain, ...names.addon_domains, ...names.parked_domains, ...names.sub_domains];
  return [
    section(
      t("customer.web-disk.logins"),
      { about: t("customer.web-disk.explain"), actions: button(t("customer.web-disk.add"), add, { kind: "main" }) },
      table(
        {
          name: t("customer.web-disk.logins"),
          rows: logins,
          empty: empty(t("customer.web-disk.none")),
          find: t("customer.web-disk.find"),
          columns: [
            { name: t("customer.web-disk.login"), value: (l) => l.login, show: (l) => code(l.login), wide: true },
            { name: t("customer.web-disk.folder"), value: (l) => l.reldir, show: (l) => (l.reldir ? code(l.reldir) : t("customer.web-disk.home")) },
            { name: t("customer.web-disk.rights"), value: (l) => t(l.perms === "ro" ? "customer.web-disk.read" : "customer.web-disk.write") },
            { name: t("customer.web-disk.digest"), value: (l) => t(l.hasdigest ? "customer.web-disk.on" : "customer.web-disk.off") },
          ],
          actions: (l) => [
            button(t("customer.web-disk.change"), () => change(l), { about: l.login }),
            button(t("customer.web-disk.newpassword"), () => password(l), { about: l.login }),
            button(t("customer.web-disk.delete"), () => remove(l), { about: l.login, kind: "danger" }),
          ],
        },
        view,
      ),
    ),
    section(
      t("customer.web-disk.connect"),
      { about: t("customer.web-disk.connectabout") },
      facts([
        [t("customer.web-disk.address"), code(`https://${location.hostname}:2078`)],
        [t("customer.web-disk.windows"), code(`\\\\${location.hostname}@SSL@2078\\DavWWWRoot`)],
        [t("customer.web-disk.main"), t("customer.web-disk.mainabout")],
      ]),
    ),
    section(
      t("customer.web-disk.old"),
      {
        about: t("customer.web-disk.oldabout"),
        actions: own.hasdigest ? button(t("customer.web-disk.switchoff"), switchOff) : button(t("customer.web-disk.switchon"), switchOn),
      },
      facts([
        [t("customer.web-disk.own"), own.hasdigest ? badge("warn", t("customer.web-disk.on")) : badge("info", t("customer.web-disk.off"))],
        [t("customer.web-disk.plain"), code(t("customer.web-disk.plainaddress", { host: location.hostname }))],
      ]),
      el("p", { class: "hint" }, t("customer.web-disk.plainhint")),
    ),
  ];
});

const place = (value) => ({ name: "homedir", label: t("customer.web-disk.folder"), kind: "code", required: true, value, hint: t("customer.web-disk.folderhint") });
const rights = (value) => ({ name: "perms", label: t("customer.web-disk.rights"), kind: "select", options: [["rw", t("customer.web-disk.write")], ["ro", t("customer.web-disk.read")]], value });
const hidden = (value) => ({ name: "private", label: t("customer.web-disk.private"), kind: "checkbox", value, hint: t("customer.web-disk.privatehint") });
const digest = (value) => ({ name: "enabledigest", label: t("customer.web-disk.digestlabel"), kind: "checkbox", value, hint: t("customer.web-disk.digesthint") });
const flags = (v, ...all) => Object.fromEntries(all.map((n) => [n, v[n] ? 1 : 0]));

function add() {
  ask({
    title: t("customer.web-disk.add"),
    fields: [
      { name: "user", label: t("customer.web-disk.login"), kind: "code", required: true },
      { name: "domain", label: t("customer.web-disk.domain"), kind: "select", options: domains },
      { name: "password", label: t("kit.password"), kind: "newpassword", required: true },
      place(""), rights("rw"), hidden(true), digest(false),
    ],
    submit: t("customer.web-disk.add"),
    run: async (v) => {
      const made = await uapi("WebDisk/add_user", { ...v, ...flags(v, "private", "enabledigest") });
      say(t("customer.web-disk.added", { login: made.login }));
      return everything.reload;
    },
  });
}

function change(l) {
  ask({
    title: t("customer.web-disk.changetitle", { login: l.login }),
    fields: [place(l.reldir || "/"), rights(l.perms), hidden(l.private === 1)],
    submit: t("customer.web-disk.save"),
    run: async (v) => {
      await uapi("WebDisk/set_homedir", { user: l.login, homedir: v.homedir, ...flags(v, "private") });
      if (v.perms !== l.perms) await uapi("WebDisk/set_permissions", { user: l.login, perms: v.perms });
      say(t("customer.web-disk.saved", { login: l.login }));
      return everything.reload;
    },
  });
}

function password(l) {
  ask({
    title: t("customer.web-disk.passwordtitle", { login: l.login }),
    fields: [{ name: "password", label: t("kit.password"), kind: "newpassword", required: true }, digest(l.hasdigest === 1)],
    submit: t("customer.web-disk.save"),
    run: async (v) => {
      await uapi("WebDisk/set_password", { user: l.login, password: v.password, ...flags(v, "enabledigest") });
      say(t("customer.web-disk.saved", { login: l.login }));
      return everything.reload;
    },
  });
}

function remove(l) {
  ask({
    title: t("customer.web-disk.deletetitle", { login: l.login }),
    text: t("customer.web-disk.deletetext"),
    fields: [l.reldir && { name: "destroy", label: t("customer.web-disk.destroy", { folder: l.reldir }), kind: "checkbox" }],
    submit: t("customer.web-disk.delete"),
    danger: true,
    run: async (v) => {
      const { notes } = await uapiWithNotes("WebDisk/delete_user", { user: l.login, destroy: v.destroy ? 1 : 0 });
      say([t("customer.web-disk.deleted", { login: l.login }), ...notes].join(" "), notes.length > 0 ? "warn" : "good");
      return everything.reload;
    },
  });
}

function switchOn() {
  ask({
    title: t("customer.web-disk.switchontitle"),
    text: t("customer.web-disk.switchontext"),
    fields: [{ name: "password", label: t("customer.web-disk.accountpassword"), kind: "password", required: true }],
    submit: t("customer.web-disk.switchon"),
    run: async (v) => {
      await uapi("Passwd/set_digest_auth", { enabledigest: 1, password: v.password });
      say(t("customer.web-disk.switchedon"));
      return everything.reload;
    },
  });
}

async function switchOff() {
  try {
    await uapi("Passwd/set_digest_auth", { enabledigest: 0 });
    say(t("customer.web-disk.switchedoff"));
  } catch (error) {
    say(error.message, "bad");
  }
  await everything.reload();
}

show(everything);
