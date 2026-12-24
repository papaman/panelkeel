// Moving accounts here: signing in to the other server, and everything that was moved.
import { button, code, el, link, number, t, timeOf } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { stateOf } from "../shared/transfers.js";

const view = memory({ sort: 1, down: true });

/** Starts a transfer and opens it. `key` is the fingerprint that the person has accepted. */
async function begin(asServer, { host, port, user, login, secret, trusted, resellers }, key) {
  const common = { host, port, unrestricted_restore: trusted ? 1 : 0, tls_fingerprint: key };
  let id;
  if (asServer) {
    const { data } = await whm("create_remote_root_transfer_session", {
      ...common,
      user,
      [login]: secret,
      copy_reseller_privs: trusted && resellers ? 1 : 0,
      comm_transport: "https",
      compressed: 1,
      enable_custom_pkgacct: 0,
      low_priority: 0,
      restore_threads: 2,
      transfer_threads: 2,
      unencrypted: 0,
      use_backups: 0,
    });
    id = data.transfer_session_id;
  } else {
    id = (await whm("create_remote_user_transfer_session", { ...common, password: secret })).data.transfer_session_id;
    await whm("enqueue_transfer_item", { transfer_session_id: id, module: "AccountRemoteUser", user, localuser: user });
  }
  location.assign(screenAt("transfer", { id }));
}

function accept(asServer, values, key) {
  ask({
    title: t("server.transfers.knowtitle", { host: values.host }),
    text: [t("server.transfers.know"), el("p", {}, code(key)), t("server.transfers.compare")],
    submit: t("server.transfers.same"),
    run: () => begin(asServer, values, key),
  });
}

function signIn(asServer) {
  ask({
    title: t(asServer ? "server.transfers.servertitle" : "server.transfers.accounttitle"),
    text: t(asServer ? "server.transfers.servertext" : "server.transfers.accounttext"),
    fields: [
      { name: "host", label: t("server.transfers.host"), kind: "code", required: true, most: 253, hint: t("server.transfers.hosthint") },
      { name: "port", label: t("server.transfers.port"), kind: "number", required: true, min: 1, max: 65535, value: asServer ? 2087 : 2083 },
      { name: "user", label: t(asServer ? "server.transfers.administrator" : "server.transfers.accountuser"), kind: "code", required: true, value: asServer ? "root" : "" },
      asServer && { name: "login", label: t("server.transfers.login"), kind: "select", options: [["password", t("kit.password")], ["api_token", t("server.transfers.token")]] },
      { name: "secret", label: t(asServer ? "server.transfers.secret" : "server.transfers.accountpassword"), kind: "password", required: true, autocomplete: "new-password", hint: t("server.transfers.secrethint") },
      { name: "trusted", label: t("server.transfers.trusted"), kind: "checkbox", value: asServer, hint: t("server.transfers.trustedhint") },
      asServer && { name: "resellers", label: t("server.transfers.resellers"), kind: "checkbox", hint: t("server.transfers.resellershint") },
    ].filter(Boolean),
    submit: t("server.transfers.continue"),
    run: async (values) => {
      const { data } = await whm("panelkeel_transfer_identify", { host: values.host, port: values.port });
      if (data.trusted) return begin(asServer, values);
      return () => accept(asServer, values, data.fingerprint);
    },
  });
}

const sessions = area(async () => {
  const { data } = await whm("panelkeel_transfer_sessions");
  const start = [
    button(t("server.transfers.asserver"), () => signIn(true), { kind: "main" }),
    button(t("server.transfers.asaccount"), () => signIn(false)),
  ];
  return section(
    t("server.transfers.sessions"),
    { about: t("server.transfers.sessionsabout"), actions: start },
    table(
      {
        name: t("server.transfers.sessions"),
        rows: data.sessions,
        empty: empty(t("server.transfers.none")),
        find: t("server.transfers.find"),
        columns: [
          { name: t("server.transfers.from"), value: (s) => s.host, show: (s) => link(s.host, screenAt("transfer", { id: s.transfer_session_id })) },
          { name: t("server.transfers.begun"), value: (s) => s.create_time, show: (s) => timeOf(s.create_time) },
          { name: t("server.transfers.moved"), value: (s) => s.done_count, show: (s) => t("customer.home.of", { used: number(s.done_count), most: number(s.item_count) }), number: true },
          { name: t("server.accounts.state"), value: (s) => stateOf(s).textContent, show: stateOf },
        ],
      },
      view,
    ),
  );
});

const own = area(async () => {
  const { data } = await whm("panelkeel_transfer_fingerprint");
  return section(t("server.transfers.away"), { about: t("server.transfers.awayabout") }, el("p", {}, code(data.fingerprint)));
});

show(sessions, own);
