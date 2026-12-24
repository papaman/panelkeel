import { badge, button, code, el, facts, t, timeOf } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, main, say, section, show } from "../kit/screen.js";
import { table } from "../kit/table.js";

const change = section(
  t("customer.password.change"),
  { about: t("customer.password.changeabout") },
  form({
    fields: [
      { name: "old", label: t("customer.password.current"), kind: "password", required: true },
      { name: "new", label: t("kit.newpassword"), kind: "newpassword", required: true, least: 5, hint: t("customer.password.hint") },
    ],
    submit: t("customer.password.change"),
    run: async (v) => {
      await uapi("Users/change_password", { oldpass: v.old, newpass: v.new });
      // The change ended this session as well, so nothing else here can work.
      const next = el("a", { class: "button main", href: "/login/" }, t("kit.signedout.go"));
      show(section(t("customer.password.done"), { about: t("customer.password.doneabout") }, el("div", { class: "row" }, next)));
      next.focus();
    },
  }),
);

const sessions = section(
  t("customer.password.sessions"),
  { about: t("customer.password.sessionsabout") },
  area(async () =>
    table({
      name: t("customer.password.sessions"),
      rows: await uapi("ActiveSessions/list_active_sessions"),
      empty: t("customer.password.nosessions"),
      columns: [
        { name: t("customer.password.address"), value: (s) => s.ip_address, show: (s) => [code(s.ip_address), " ", s.is_current ? badge("good", t("customer.password.this")) : ""] },
        { name: t("customer.password.opened"), value: (s) => t(s.is_possessed ? "customer.password.operator" : "customer.password.bypassword") },
        { name: t("customer.password.last"), value: (s) => -s.last_active, show: (s) => timeOf(s.last_active) },
      ],
    }),
  ),
);

/** A team user has no entry anywhere else to change this. For the account's own user there is nothing. */
const mine = area(async () => {
  const me = await uapi("PanelKeelTeam/get_me");
  if (!me) return [];
  const edit = () =>
    ask({
      title: t("customer.password.details"),
      fields: [
        { name: "email1", label: t("customer.team-user.contact"), kind: "email", required: true, value: me.info["contact-email"] },
        { name: "email2", label: t("customer.team-user.second"), kind: "email", value: me.info["secondary-contact-email"] },
      ],
      submit: t("customer.password.save"),
      run: async (v) => {
        await uapi("PanelKeelTeam/change_me", v, { empty: true });
        say(t("customer.password.saved"));
        return mine.reload;
      },
    });
  return section(
    t("customer.password.details"),
    { about: t("customer.password.detailsabout"), actions: button(t("customer.password.edit"), edit) },
    facts([
      [t("customer.team-user.contact"), me.info["contact-email"]],
      me.info["secondary-contact-email"] && [t("customer.team-user.second"), me.info["secondary-contact-email"]],
    ]),
  );
});

// Until the password is changed, the server answers nothing else.
show(change, ...("must" in main.dataset ? [] : [mine, sessions]));
