import { badge, button, code, el, link, many, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory({ inAddress: true });
const SET = { allow: "unsuspend_outgoing_email", hold: "hold_outgoing_email", refuse: "suspend_outgoing_email" };
const stateOf = (a) => (a.outgoing_mail_suspended ? "refuse" : a.outgoing_mail_hold ? "hold" : "allow");
const WORDS = { allow: ["good", t("email.allow")], hold: ["warn", t("email.hold")], refuse: ["bad", t("email.refuse")] };

const list = area(async () => {
  const { data } = await whm("listaccts", { want: "user,domain,outgoing_mail_hold,outgoing_mail_suspended" });
  return [
    table(
      {
        name: t("server.mail-accounts.name"),
        rows: data.acct,
        empty: empty(t("server.accounts.none")),
        find: t("server.accounts.find"),
        filter: {
          label: t("server.mail-accounts.outgoing"),
          options: [["", t("server.accounts.all")], ["allow", t("email.allow")], ["hold", t("email.hold")], ["refuse", t("email.refuse")]],
          test: (a, state) => stateOf(a) === state,
        },
        columns: [
          { name: t("server.accounts.domain"), value: (a) => a.domain, show: (a) => link(a.domain, screenAt("account", { user: a.user })) },
          { name: t("server.accounts.user"), value: (a) => a.user, show: (a) => code(a.user) },
          { name: t("server.mail-accounts.outgoing"), value: (a) => WORDS[stateOf(a)][1], show: (a) => badge(...WORDS[stateOf(a)]) },
        ],
        actions: (a) => [
          button(t("server.mail-accounts.change"), () => outgoing(a), { about: a.user }),
          button(t("server.mail-accounts.boxes"), () => boxes(a.user), { about: a.user }),
          button(t("server.mail-accounts.forward"), () => forward(a.user), { about: a.user }),
          button(t("server.mail-accounts.repair"), () => repair(a.user), { about: a.user }),
          button(t("server.mail-accounts.signout"), () => signOut(a.user), { about: a.user }),
        ],
      },
      view,
    ),
  ];
});

function outgoing(a) {
  ask({
    title: t("server.mail-accounts.outgoingtitle", { user: a.user }),
    text: t("server.mail-accounts.outgoingtext"),
    fields: [
      {
        name: "state",
        label: t("server.mail-accounts.outgoing"),
        kind: "select",
        value: stateOf(a),
        options: [["allow", t("email.allow")], ["hold", t("email.hold")], ["refuse", t("email.refuse")]],
      },
    ],
    submit: t("server.mail-accounts.save"),
    run: async ({ state }) => {
      await whm(SET[state], { user: a.user });
      say(t("server.mail-accounts.changed", { user: a.user }));
      return list.reload;
    },
  });
}

function boxes(user) {
  const content = area(async () => {
    const { pops } = (await whm("list_pops_for", { user })).data;
    return pops.length ? el("ul", { class: "plain" }, pops.map((p) => el("li", {}, code(p)))) : empty(t("server.mail-accounts.none"));
  });
  showDialog({ title: t("server.mail-accounts.boxestitle", { user }), content });
}

async function forward(user) {
  let to;
  try {
    to = (await whm("get_user_email_forward_destination", { user })).data.forward_to;
  } catch (error) {
    return say(error.message, "bad");
  }
  ask({
    title: t("server.mail-accounts.forwardtitle", { user }),
    text: t("server.mail-accounts.forwardtext"),
    fields: [{ name: "to", label: t("server.mail-accounts.addresses"), kind: "textarea", rows: 3, value: to.join("\n"), hint: t("server.mail-accounts.addresseshint", { user }) }],
    submit: t("server.mail-accounts.save"),
    run: async (v) => {
      // The account's own name is its own mailbox.
      const all = v.to.split(/[\s,]+/).filter(Boolean);
      await whm("set_user_email_forward_destination", { user, forward_to: all.length ? all.join(",") : user });
      say(t("server.mail-accounts.changed", { user }));
    },
  });
}

function repair(user) {
  ask({
    title: t("server.mail-accounts.repairtitle", { user }),
    text: t("server.mail-accounts.repairtext"),
    submit: t("server.mail-accounts.repair"),
    run: async () => {
      const { changed, foreign } = (await whm("panelkeel_repair_mail_permissions", { user })).data;
      const done = many("server.mail-accounts.repaired", changed, { user });
      // Root writes in no home directory, so these need a person.
      say(foreign ? `${done} ${many("server.mail-accounts.foreign", foreign)}` : done, foreign ? "info" : "good");
    },
  });
}

function signOut(user) {
  ask({
    title: t("server.mail-accounts.signouttitle", { user }),
    text: t("customer.mailboxes.signouttext"),
    submit: t("server.mail-accounts.signout"),
    run: async () => {
      await whm("terminate_cpuser_mailbox_sessions", { username: user });
      say(t("server.mail-accounts.signedout", { user }));
    },
  });
}

show(list);
