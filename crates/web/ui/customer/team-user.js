// Makes a team user, or changes the one that the address names.
import { el, t } from "../kit/dom.js";
import { screenAt, uapi, uapiWithNotes } from "../kit/api.js";
import { field, form } from "../kit/form.js";
import { area, query, section, show } from "../kit/screen.js";

const ROLES = ["web", "email", "database", "admin"];
const hints = { web: t("customer.team-user.webhint"), email: t("customer.team-user.emailhint"), database: t("customer.team-user.databasehint"), admin: t("customer.team-user.adminhint") };
const names = { web: t("customer.team.web"), email: t("customer.team.email"), database: t("customer.team.database"), admin: t("customer.team.admin") };
const user = query("user");

const group = (title, ...content) => el("fieldset", {}, el("legend", {}, title), ...content);
const day = (unix) => {
  if (!unix) return "";
  const at = new Date(unix * 1000);
  return [at.getFullYear(), String(at.getMonth() + 1).padStart(2, "0"), String(at.getDate()).padStart(2, "0")].join("-");
};
/** The end of the chosen day where the visitor is. */
const end = (text) => Math.floor(new Date(`${text}T23:59:59`).getTime() / 1000);

function access(now) {
  const box = (name, label, hint) => field({ name, label, kind: "checkbox", value: now?.[name], hint });
  const folder = (name, service) => field({ name, label: t("customer.team-user.folder", { service }), kind: "code", hint: t("customer.team-user.folderhint") });
  return group(
    t("customer.team-user.services"),
    el("p", { class: "hint" }, t("customer.team-user.serviceshint")),
    box("email", t("customer.team-user.email")),
    box("ftp", t("customer.team-user.ftp")),
    !now?.ftp && folder("ftpdir", t("customer.team-user.ftp")),
    box("webdisk", t("customer.team-user.webdisk")),
    !now?.webdisk && folder("webdiskdir", t("customer.team-user.webdisk")),
  );
}

/** Only what changes, so that nothing else is touched. */
function services(v, now = {}) {
  const out = {};
  for (const name of ["email", "ftp", "webdisk"]) {
    if (v[name] === Boolean(now[name])) continue;
    out[`services.${name}.enabled`] = v[name] ? 1 : 0;
    if (v[name] && v[`${name}dir`]) out[`services.${name}.homedir`] = v[`${name}dir`];
  }
  return out;
}

const chosen = (v) => ROLES.filter((r) => v[`role-${r}`]).join(",");
const back = () => location.assign(screenAt("team"));

function fields(m, now) {
  return [
    !m && { name: "user", label: t("customer.team-user.user"), kind: "code", required: true, most: 64, hint: t("customer.team-user.userhint") },
    { name: "email1", label: t("customer.team-user.contact"), kind: "email", required: true, value: m?.["contact-email"], hint: t("customer.team-user.contacthint") },
    { name: "email2", label: t("customer.team-user.second"), kind: "email", value: m?.["secondary-contact-email"] },
    group(
      t("customer.team.roles"),
      el("p", { class: "hint" }, t("customer.team-user.roleshint")),
      ROLES.map((r) => field({ name: `role-${r}`, label: names[r], kind: "checkbox", value: m?.roles.includes(r), hint: hints[r] })),
    ),
    access(now),
    { name: "expires", label: t("customer.team-user.expires"), kind: "date", value: day(m?.expire_date), hint: t("customer.team-user.expireshint") },
    { name: "notes", label: t("customer.team-user.notes"), most: 100, value: m?.notes },
    { name: "password", label: t("kit.password"), kind: "newpassword", hint: m ? t("customer.team-user.keephint") : t("customer.team-user.invitehint") },
  ];
}

const add = () =>
  section(
    t("customer.team-user.add"),
    { about: t("customer.team-user.addabout") },
    form({
      fields: fields(),
      submit: t("customer.team.add"),
      cancel: back,
      run: async (v) => {
        const { notes } = await uapiWithNotes("Team/add_team_user", {
          user: v.user, email1: v.email1, email2: v.email2, notes: v.notes, roles: chosen(v),
          expire_date: v.expires && end(v.expires), password: v.password, activation_email: v.password ? 0 : 1, ...services(v),
        });
        done(t("customer.team-user.added", { user: v.user }), notes);
      },
    }),
  );

function done(title, notes) {
  const next = el("a", { class: "button main", href: screenAt("team") }, t("customer.team-user.back"));
  show(section(title, {}, notes.map((n) => el("p", {}, n)), el("div", { class: "row" }, next)));
  next.focus();
}

const change = () =>
  area(async () => {
    const m = (await uapi("Team/list_team")).find((x) => x.username === user);
    if (!m) throw new Error(t("customer.team-user.missing", { user }));
    const now = { email: Number(m.services.email) === 1, ftp: Number(m.services.ftp) === 1, webdisk: Number(m.services.webdisk) === 1 };
    return section(
      t("customer.team-user.edit", { user }),
      {},
      form({
        fields: fields(m, now),
        submit: t("customer.team-user.save"),
        cancel: back,
        run: async (v) => {
          const more = services(v, now);
          if (v.password) more.password = v.password;
          if (v.expires && v.expires !== day(m.expire_date)) more.set_expire = end(v.expires);
          // An empty text or no role means just that here.
          const { notes } = await uapiWithNotes("Team/edit_team_user", { user, email1: v.email1, email2: v.email2, notes: v.notes, set_role: chosen(v), ...more }, { empty: true });
          if (!v.expires && m.expire_date) await uapi("Team/cancel_expire", { user });
          done(t("customer.team-user.saved", { user }), notes);
        },
      }),
    );
  });

show(user ? change() : add());
