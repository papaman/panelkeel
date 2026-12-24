import { badge, button, bytes, code, el, facts, limit, many, megabytes, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask, askTyped, show as showDialog } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { scale } from "../kit/gauge.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { addressFields, mailDomains, mailHost, noServer, typed } from "../shared/mail.js";
import { openTab } from "../shared/open-tab.js";

const view = memory();
let domains, limits, largest;
/** Mailboxes whose owners sign in to webmail with a code. */
let coded = [];

/** The main mailbox belongs to the account itself: its name signs in, with the account's password. */
const isMain = (m) => !m.login.includes("@");

const list = area(async () => {
  const host = await mailHost();
  let boxes, webmail;
  [domains, limits, largest, boxes, webmail, coded] = await Promise.all([
    mailDomains(),
    uapi("Variables/get_user_information", { name: ["maximum_mail_accounts"] }),
    uapi("Email/get_max_email_quota_mib"),
    uapi("Email/list_pops_with_disk", { get_restrictions: 1, no_disk: host ? 0 : 1 }),
    uapi("WebmailApps/list_webmail_apps"),
    uapi("PanelKeelWebmail/list_two_factor"),
  ]);
  return [
    noServer(host),
    section(
      t("customer.mailboxes.name"),
      { about: t("customer.mailboxes.used", { used: boxes.filter((m) => !isMain(m)).length, most: limit(limits.maximum_mail_accounts) }) },
      table(
        {
          name: t("customer.mailboxes.name"),
          rows: boxes,
          empty: empty(t("customer.mailboxes.none")),
          find: t("customer.mailboxes.find"),
          create: button(t("customer.mailboxes.create"), create, { kind: "main" }),
          columns: [
            {
              name: t("email.address"),
              value: (m) => m.login,
              // The main one stays on top.
              sort: (m) => (isMain(m) ? "" : m.login),
              show: (m) => [code(m.login), isMain(m) && el("p", { class: "hint" }, t("customer.mailboxes.main"))],
            },
            { name: t("customer.mailboxes.space"), value: (m) => m._diskused, show: (m) => (host ? space(m) : t("kit.unavailable")) },
            { name: t("customer.mailboxes.state"), value: (m) => states(m).map((s) => s[1]).join(" "), show: (m) => el("div", { class: "row" }, states(m).map((s) => badge(...s))) },
          ],
          actions: (m) => [
            webmail.length > 0 && button(t("customer.mailboxes.webmail"), () => openWebmail(m), { about: m.login }),
            button(t("customer.mailboxes.connect"), () => connect(m), { about: m.login }),
            !isMain(m) && button(t("customer.mailboxes.password"), () => password(m.login), { about: m.login }),
            button(t("customer.mailboxes.change"), () => change(m), { about: m.login }),
            coded.includes(m.login) && button(t("customer.mailboxes.forgetcode"), () => forgetCode(m.login), { about: m.login }),
            !isMain(m) && button(t("customer.mailboxes.delete"), () => remove(m.login), { about: m.login, kind: "danger" }),
          ],
        },
        view,
      ),
    ),
    section(
      t("customer.mailboxes.sessions"),
      { about: t("customer.mailboxes.sessionsabout") },
      el("div", { class: "row" }, button(t("customer.mailboxes.signout"), signOut)),
    ),
  ];
});

const openWebmail = (m) =>
  openTab(async (host) => {
    const [login, domain] = m.login.split("@");
    const s = isMain(m)
      ? await uapi("Session/create_webmail_session_for_self")
      : await uapi("Session/create_webmail_session_for_mail_user", { login, domain });
    return `https://${host}:2096${s.token}/login/?session=${encodeURIComponent(s.session)}`;
  }, t("customer.mailboxes.webmailopened", { address: m.login }));

const space = (m) =>
  m._diskquota
    ? [t("customer.home.of", { used: bytes(m._diskused), most: bytes(m._diskquota) }), scale(m._diskused, m._diskquota)]
    : t("customer.home.of", { used: bytes(m._diskused), most: t("kit.unlimited") });

function states(m) {
  const all = [
    m.suspended_login && ["bad", t("customer.mailboxes.nologin")],
    m.suspended_incoming && ["bad", t("customer.mailboxes.noincoming")],
    m.suspended_outgoing && ["bad", t("customer.mailboxes.nooutgoing")],
    m.hold_outgoing && ["warn", t("customer.mailboxes.held")],
  ].filter(Boolean);
  return all.length ? all : [["good", t("customer.mailboxes.working")]];
}

/** What the server answers when nothing limits a mailbox, in MB. */
const NO_LIMIT = 2 ** 32;
const quotaField = (value) => ({
  name: "quota",
  label: t("customer.mailboxes.quota"),
  kind: "number",
  min: 1,
  max: largest,
  value,
  hint: largest >= NO_LIMIT ? t("customer.mailboxes.quotahint") : t("customer.mailboxes.mosthint", { most: megabytes(largest) }),
});

function create() {
  ask({
    title: t("customer.mailboxes.create"),
    fields: [
      ...addressFields(domains, t("customer.mailboxes.local")),
      { name: "password", label: t("kit.password"), kind: "newpassword", required: true, least: 5 },
      quotaField(""),
      { name: "welcome", label: t("customer.mailboxes.welcome"), kind: "checkbox", value: true },
    ],
    submit: t("customer.mailboxes.create"),
    run: async (v) => {
      await uapi("Email/add_pop", { email: typed(v), password: v.password, quota: v.quota || "unlimited", send_welcome_email: v.welcome ? 1 : 0 });
      say(t("customer.mailboxes.created", { address: typed(v) }));
      return list.reload;
    },
  });
}

function password(address) {
  ask({
    title: t("customer.mailboxes.passwordtitle", { address }),
    text: t("customer.mailboxes.passwordtext"),
    fields: [{ name: "password", label: t("kit.newpassword"), kind: "newpassword", required: true, least: 5 }],
    submit: t("customer.mailboxes.password"),
    run: async (v) => {
      await uapi("Email/passwd_pop", { email: address, password: v.password });
      say(t("customer.mailboxes.passwordset", { address }));
    },
  });
}

/** For somebody who lost the phone with the app. */
function forgetCode(email) {
  ask({
    title: t("customer.mailboxes.forgetcodetitle", { address: email }),
    text: t("customer.mailboxes.forgetcodetext"),
    submit: t("customer.mailboxes.forgetcode"),
    danger: true,
    run: async () => {
      await uapi("PanelKeelWebmail/forget_two_factor", { email });
      say(t("customer.mailboxes.codeforgotten", { address: email }));
      return list.reload;
    },
  });
}

/** Only what differs is sent, one call for each setting. */
async function change(m) {
  const email = m.login;
  let plus, waiting;
  try {
    [plus, waiting] = await Promise.all([
      uapi("Email/get_mailbox_autocreate", { email }),
      m.hold_outgoing && !isMain(m) ? uapi("Email/get_held_message_count", { email }) : 0,
    ]);
  } catch (error) {
    return say(error.message, "bad");
  }
  const quota = m._diskquota ? String(m._diskquota / 1048576) : "";
  const outgoing = m.suspended_outgoing ? "refuse" : m.hold_outgoing ? "hold" : "allow";
  const now = { quota, login: !m.suspended_login, incoming: !m.suspended_incoming, outgoing, plus: Boolean(plus) };
  const calls = {
    quota: (v) => uapi("Email/edit_pop_quota", { email, quota: v || "unlimited" }),
    login: (v) => uapi(v ? "Email/unsuspend_login" : "Email/suspend_login", { email }),
    incoming: (v) => uapi(v ? "Email/unsuspend_incoming" : "Email/suspend_incoming", { email }),
    outgoing: (v) => uapi({ allow: "Email/unsuspend_outgoing", hold: "Email/hold_outgoing", refuse: "Email/suspend_outgoing" }[v], { email }),
    plus: (v) => uapi(v ? "Email/enable_mailbox_autocreate" : "Email/disable_mailbox_autocreate", { email }),
  };
  const discard = () =>
    ask({
      title: t("customer.mailboxes.discardtitle", { address: email }),
      text: t("customer.mailboxes.discardtext"),
      submit: t("customer.mailboxes.discard"),
      danger: true,
      run: async () => {
        await uapi("Email/delete_held_messages", { email });
        say(t("customer.mailboxes.discarded", { address: email }));
        return () => location.reload();
      },
    });
  ask({
    title: t("customer.mailboxes.changetitle", { address: email }),
    text: isMain(m) ? t("customer.mailboxes.mainabout") : undefined,
    fields: [
      ...(isMain(m)
        ? []
        : [
            quotaField(quota),
            { name: "login", label: t("customer.mailboxes.login"), kind: "checkbox", value: now.login, hint: t("customer.mailboxes.loginhint") },
            { name: "incoming", label: t("customer.mailboxes.incoming"), kind: "checkbox", value: now.incoming, hint: t("customer.mailboxes.incominghint") },
            {
              name: "outgoing",
              label: t("customer.mailboxes.outgoing"),
              kind: "select",
              value: outgoing,
              options: [["allow", t("email.allow")], ["hold", t("email.hold")], ["refuse", t("email.refuse")]],
            },
            waiting > 0 && el("div", { class: "row" }, many("customer.mailboxes.waiting", waiting), button(t("customer.mailboxes.discard"), discard, { kind: "danger" })),
          ]),
      { name: "plus", label: t("customer.mailboxes.plus"), kind: "checkbox", value: now.plus, hint: t("customer.mailboxes.plushint") },
    ],
    submit: t("customer.mailboxes.save"),
    run: async (wanted) => {
      try {
        for (const [name, set] of Object.entries(calls)) {
          if (!(name in wanted) || wanted[name] === now[name]) continue;
          await set(wanted[name]);
          now[name] = wanted[name];
        }
      } catch (error) {
        // Some of it may be in effect already.
        await list.reload();
        throw error;
      }
      say(t("customer.mailboxes.changed", { address: email }));
      return list.reload;
    },
  });
}

function remove(address) {
  askTyped({
    word: address,
    title: t("customer.mailboxes.deletetitle", { address }),
    text: t("customer.mailboxes.deletetext"),
    submit: t("customer.mailboxes.delete"),
    run: async () => {
      await uapi("Email/delete_pop", { email: address });
      say(t("customer.mailboxes.deleted", { address }));
      return list.reload;
    },
  });
}

/** What a mail program asks for. */
function connect(m) {
  const account = m.login;
  let box;
  const content = area(async () => {
    const s = await uapi("Email/get_client_settings", { account });
    if (!s.inbox_host) throw new Error(t("email.noserver"));
    const secure = (port) => [code(port), ` ${t("customer.mailboxes.tls")}`];
    return [
      facts([
        [t("frame.user"), code(s.inbox_username)],
        [t("kit.password"), t(isMain(m) ? "customer.mailboxes.mainpassword" : "customer.mailboxes.boxpassword")],
        [t("customer.mailboxes.server"), code(s.inbox_host)],
        [t("customer.mailboxes.imap"), secure(s.inbox_port)],
        [t("customer.mailboxes.pop"), secure(995)],
        [t("customer.mailboxes.smtp"), secure(s.smtp_port)],
      ]),
      el("p", { class: "hint" }, t("customer.mailboxes.connecthint")),
      form({
        fields: [{ name: "to", label: t("customer.mailboxes.sendto"), kind: "email", required: true }],
        submit: t("customer.mailboxes.send"),
        kind: "",
        run: async ({ to }) => {
          await uapi("Email/dispatch_client_settings", { account, to });
          // A message would be hidden behind the dialog.
          box.close();
          say(t("customer.mailboxes.sent", { to }));
        },
      }),
    ];
  });
  box = showDialog({ title: t("customer.mailboxes.connecttitle", { address: account }), content });
}

function signOut() {
  ask({
    title: t("customer.mailboxes.signouttitle"),
    text: t("customer.mailboxes.signouttext"),
    submit: t("customer.mailboxes.signout"),
    run: async () => {
      await uapi("Email/terminate_mailbox_sessions");
      say(t("customer.mailboxes.signedout"));
    },
  });
}

show(list);
