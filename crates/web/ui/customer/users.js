import { badge, button, code, el, link, may, note, t } from "../kit/dom.js";
import { screenAt, uapi, uapiWithNotes } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const SERVICES = ["email", "ftp", "webdisk"];
const names = { email: t("customer.users.email"), ftp: t("customer.users.ftp"), webdisk: t("customer.users.webdisk") };
const view = memory();
let domains = [];

const active = (u) => SERVICES.filter((s) => u.services[s].enabled === 1);
const list = (all) => all.map((s) => names[s]).join(", ");
/** The logins with the same name that are not a part of the user yet. */
const waiting = (u) => u.merge_candidates.flatMap(active);
const at = (u) => ({ username: u.username, domain: u.domain });

const everything = area(async () => {
  const [all, owned] = await Promise.all([uapi("UserManager/list_users"), uapi("DomainInfo/list_domains")]);
  domains = [owned.main_domain, ...owned.addon_domains, ...owned.parked_domains, ...owned.sub_domains];
  const add = () => button(t("customer.users.add"), create, { kind: "main" });
  return section(
    t("customer.users.name"),
    { about: t("customer.users.explain"), actions: [may("team_manager") && link(t("customer.users.team"), screenAt("team")), add()] },
    table(
      {
        name: t("customer.users.name"),
        rows: all.filter((u) => u.type !== "cpanel"),
        empty: empty(t("customer.users.none")),
        find: t("customer.users.find"),
        columns: [
          { name: t("customer.users.user"), value: (u) => `${u.full_username} ${u.real_name ?? ""}`, sort: (u) => u.full_username, show: (u) => [code(u.full_username), u.real_name && el("p", { class: "hint" }, u.real_name)], wide: true },
          { name: t("customer.users.kind"), value: (u) => t(u.type === "sub" ? "customer.users.one" : "customer.users.alone"), show: kind },
          { name: t("customer.users.services"), value: (u) => list(active(u)) || t("customer.users.noservice"), show: services },
        ],
        actions,
      },
      view,
    ),
  );
});

function kind(u) {
  if (u.type !== "sub") return t("customer.users.alone");
  if (u.has_invite) return [t("customer.users.one"), " ", badge("info", t("customer.users.invited"))];
  if (u.has_expired_invite) return [t("customer.users.one"), " ", badge("warn", t("customer.users.late"))];
  return t("customer.users.one");
}

function services(u) {
  const free = waiting(u);
  return [list(active(u)) || t("customer.users.noservice"), free.length > 0 && note("info", t("customer.users.waiting", { services: list(free) }))].filter(Boolean);
}

function actions(u) {
  const about = u.full_username;
  if (u.type === "sub") {
    return [
      button(t("customer.users.change"), () => change(u), { about }),
      waiting(u).length > 0 && button(t("customer.users.link"), () => join(u, waiting(u)), { about }),
      active(u).length > 0 && button(t("customer.users.split"), () => split(u), { about }),
      u.can_delete === 1 && button(t("customer.users.delete"), () => remove(u), { about, kind: "danger" }),
    ];
  }
  return button(t("customer.users.make"), () => join(u, u.type === "service" ? active(u) : waiting(u)), { about });
}

/** Folders and rights of what is on. The empty folder field means the usual one. */
function access(u) {
  const now = u?.services;
  return SERVICES.flatMap((s) => [
    { name: s, label: names[s], kind: "checkbox", value: now?.[s].enabled === 1 },
    s !== "email" && { name: `${s}dir`, label: t("customer.users.folder", { service: names[s] }), kind: "code", value: now?.[s].homedir ?? "", hint: t("customer.users.folderhint") },
    s === "webdisk" && { name: "readonly", label: t("customer.users.readonly"), kind: "checkbox", value: now?.webdisk.perms === "ro" },
  ]).filter(Boolean);
}

function chosen(v) {
  const out = {};
  for (const s of SERVICES) {
    out[`services.${s}.enabled`] = v[s] ? 1 : 0;
    if (v[s] && v[`${s}dir`]) out[`services.${s}.homedir`] = v[`${s}dir`];
  }
  if (v.webdisk) out["services.webdisk.perms"] = v.readonly ? "ro" : "rw";
  return out;
}

const real = (value) => ({ name: "real_name", label: t("customer.users.real"), value });
const contact = (value) => ({ name: "alternate_email", label: t("customer.users.contact"), kind: "email", value, hint: t("customer.users.contacthint") });

function finish(text, notes) {
  say([text, ...notes].join(" "), notes.length > 0 ? "warn" : "good");
  return everything.reload;
}

function create() {
  ask({
    title: t("customer.users.add"),
    fields: [
      { name: "username", label: t("customer.users.user"), kind: "code", required: true },
      { name: "domain", label: t("customer.users.domain"), kind: "select", options: domains },
      real(), contact(),
      { name: "password", label: t("kit.password"), kind: "newpassword", required: true, hint: t("customer.users.passwordhint") },
      ...access(),
    ],
    submit: t("customer.users.add"),
    run: async (v) => {
      const { username, domain, password, real_name, alternate_email } = v;
      const { notes } = await uapiWithNotes("UserManager/create_user", { username, domain, password, real_name, alternate_email, ...chosen(v) });
      return finish(t("customer.users.added", { user: `${username}@${domain}` }), notes);
    },
  });
}

function change(u) {
  ask({
    title: t("customer.users.changetitle", { user: u.full_username }),
    text: t("customer.users.changetext"),
    fields: [
      real(u.real_name ?? ""), contact(u.alternate_email ?? ""),
      { name: "password", label: t("kit.newpassword"), kind: "newpassword", hint: t("customer.users.newpasswordhint") },
      ...access(u),
    ],
    submit: t("customer.users.save"),
    run: async (v) => {
      const more = v.password ? { password: v.password } : {};
      const { notes } = await uapiWithNotes("UserManager/edit_user", { ...at(u), real_name: v.real_name, alternate_email: v.alternate_email, ...more, ...chosen(v) }, { empty: true });
      return finish(t("customer.users.saved", { user: u.full_username }), notes);
    },
  });
}

function join(u, all) {
  ask({
    title: t("customer.users.jointitle", { user: u.full_username }),
    text: t("customer.users.jointext", { services: list(all) }),
    submit: t("customer.users.link"),
    run: async () => {
      const merge = Object.fromEntries(all.map((s) => [`services.${s}.merge`, 1]));
      const { notes } = await uapiWithNotes("UserManager/merge_service_account", { ...at(u), ...merge });
      return finish(t("customer.users.joined", { user: u.full_username }), notes);
    },
  });
}

function split(u) {
  ask({
    title: t("customer.users.splittitle", { user: u.full_username }),
    text: t("customer.users.splittext"),
    fields: [{ name: "service", label: t("customer.users.service"), kind: "select", options: active(u).map((s) => [s, names[s]]) }],
    submit: t("customer.users.split"),
    run: async (v) => {
      const { notes } = await uapiWithNotes("UserManager/unlink_service_account", { ...at(u), ...v });
      return finish(t("customer.users.saved", { user: u.full_username }), notes);
    },
  });
}

function remove(u) {
  ask({
    title: t("customer.users.deletetitle", { user: u.full_username }),
    text: t("customer.users.deletetext", { services: list(active(u)) || t("customer.users.noservice") }),
    submit: t("customer.users.delete"),
    danger: true,
    run: async () => {
      const { notes } = await uapiWithNotes("UserManager/delete_user", at(u));
      return finish(t("customer.users.deleted", { user: u.full_username }), notes);
    },
  });
}

show(everything);
