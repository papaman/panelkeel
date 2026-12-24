import { badge, button, code, dateOf, el, link, note, number, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const roles = { admin: t("customer.team.admin"), database: t("customer.team.database"), email: t("customer.team.email"), web: t("customer.team.web") };
const add = () => el("a", { class: "button main", href: screenAt("team-user") }, t("customer.team.add"));

function state(m) {
  if (m.suspend_date) return badge("bad", t("customer.team.suspended"));
  if (m.expire_date && m.expire_date * 1000 <= Date.now()) return badge("bad", t("customer.team.expired"));
  if (m.password === "") return badge("warn", t("customer.team.invited"));
  if (m.expire_date) return el("span", {}, `${t("customer.team.until")} `, dateOf(m.expire_date));
  return badge("good", t("customer.team.active"));
}

const everything = area(async () => {
  const [members, count] = await Promise.all([uapi("Team/list_team"), uapi("Team/get_team_users_with_roles_count")]);
  return section(
    t("customer.team.name"),
    { about: t("customer.team.explain"), actions: [link(t("customer.team.history"), screenAt("team-history")), add()] },
    count.used >= count.max && note("info", t("customer.team.full", { max: number(count.max) })),
    table(
      {
        name: t("customer.team.name"),
        rows: members,
        empty: empty(t("customer.team.none"), add()),
        find: t("customer.team.find"),
        columns: [
          { name: t("customer.team.user"), value: (m) => m.username, show: (m) => [code(m.username), m.notes && el("p", { class: "hint" }, m.notes)], wide: true },
          { name: t("customer.team.roles"), value: (m) => m.roles.map((r) => roles[r]).join(", ") || t("customer.team.norole") },
          { name: t("customer.team.state"), value: (m) => m.suspend_reason || m.expire_reason, show: (m) => [state(m), m.suspend_reason && el("p", { class: "hint" }, m.suspend_reason)] },
          { name: t("customer.team.last"), value: (m) => -m.lastlogin, show: (m) => (m.lastlogin ? timeOf(m.lastlogin) : t("customer.team.never")) },
        ],
        actions: (m) => [
          link(t("customer.team.edit"), screenAt("team-user", { user: m.username }), m.username),
          !m.suspend_date && button(t("customer.team.sendlink"), () => sendLink(m), { about: m.username }),
          m.suspend_date
            ? button(t("customer.team.resume"), () => resume(m), { about: m.username })
            : button(t("customer.team.suspend"), () => suspend(m), { about: m.username }),
          button(t("customer.team.delete"), () => remove(m), { about: m.username, kind: "danger" }),
        ],
      },
      view,
    ),
  );
});

function sendLink(m) {
  ask({
    title: t("customer.team.linktitle", { user: m.username }),
    text: t("customer.team.linktext", { address: m["contact-email"] }),
    submit: t("customer.team.sendlink"),
    run: async () => {
      await uapi("Team/password_reset_request", { user: m.username });
      say(t("customer.team.linksent", { address: m["contact-email"] }));
    },
  });
}

function suspend(m) {
  ask({
    title: t("customer.team.suspendtitle", { user: m.username }),
    text: t("customer.team.suspendtext"),
    fields: [{ name: "reason", label: t("customer.team.reason"), most: 100 }],
    submit: t("customer.team.suspend"),
    danger: true,
    run: async (v) => {
      await uapi("Team/suspend_team_user", { user: m.username, ...v });
      say(t("customer.team.issuspended", { user: m.username }));
      return everything.reload;
    },
  });
}

async function resume(m) {
  try {
    await uapi("Team/reinstate_team_user", { user: m.username });
    say(t("customer.team.resumed", { user: m.username }));
  } catch (error) {
    say(error.message, "bad");
  }
  await everything.reload();
}

function remove(m) {
  ask({
    title: t("customer.team.deletetitle", { user: m.username }),
    text: t("customer.team.deletetext"),
    submit: t("customer.team.delete"),
    danger: true,
    run: async () => {
      await uapi("Team/remove_team_user", { user: m.username });
      say(t("customer.team.deleted", { user: m.username }));
      return everything.reload;
    },
  });
}

show(everything);
