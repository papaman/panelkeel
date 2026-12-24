import { badge, button, code, el, link as to, note, t, timeOf } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const mailView = memory();
const keptView = memory();

const servers = area(async () => {
  const [{ data, reason }, mail, kept] = await Promise.all([
    whm("list_linked_server_nodes"),
    whm("panelkeel_list_mail_nodes").then((a) => a.data.accounts),
    whm("panelkeel_list_kept_accounts").then((a) => a.data.accounts),
  ]);
  if (mail.some((a) => moving(a))) setTimeout(() => servers.isConnected && servers.reload(), 5000);
  const able = data.payload.filter((s) => "Mail" in s.worker_capabilities).map((s) => s.alias);
  const add = () => button(t("server.linked-servers.add"), link, { kind: "main" });
  return [
    // Which servers did not answer, and why.
    reason !== "OK" && note("warn", el("p", {}, reason)),
    table(
      {
        name: t("server.linked-servers.name"),
        rows: data.payload,
        empty: empty(t("server.linked-servers.none"), add()),
        create: add(),
        columns: [
          { name: t("server.linked-servers.alias"), value: (s) => s.alias },
          { name: t("server.linked-servers.host"), value: (s) => s.hostname, show: (s) => [code(s.hostname), !s.tls_verified && [" ", badge("info", t("server.linked-servers.pinned"))]], wide: true },
          { name: t("server.linked-servers.can"), value: (s) => work(s) },
          { name: t("server.linked-servers.version"), value: (s) => s.version },
          { name: t("server.linked-servers.check"), value: (s) => s.last_check, show: (s) => timeOf(s.last_check) },
        ],
        actions: (s) => [
          button(t("server.linked-servers.change"), () => change(s), { about: s.alias }),
          button(t("server.linked-servers.remove"), () => unlink(s), { about: s.alias, kind: "danger" }),
        ],
      },
      view,
    ),
    (able.length > 0 || mail.length > 0) && mailOf(mail, able),
    kept.length > 0 && keptFor(kept),
  ];
});

const moving = (a) => a.stage === "going" || a.stage === "coming";
const STAGES = { going: "info", there: "good", coming: "info", failed: "bad" };

function mailOf(rows, able) {
  const add = () => button(t("server.linked-servers.move"), () => move(able), { kind: "main" });
  return section(
    t("server.linked-servers.mailof"),
    { about: t("server.linked-servers.mailabout") },
    table(
      {
        name: t("server.linked-servers.mailof"),
        rows,
        empty: empty(t("server.linked-servers.nomail"), able.length > 0 && add()),
        create: able.length > 0 && add(),
        columns: [
          { name: t("server.linked-servers.account"), value: (a) => a.account, show: (a) => to(a.account, screenAt("account", { user: a.account })) },
          { name: t("server.linked-servers.at"), value: (a) => a.alias },
          {
            name: t("server.linked-servers.state"),
            value: (a) => a.stage,
            show: (a) => [badge(STAGES[a.stage], t(`server.linked-servers.stage.${a.stage}`)), a.problem && el("p", {}, a.problem)],
            wide: true,
          },
        ],
        actions: (a) =>
          a.stage === "there" && [
            button(t("server.linked-servers.back"), () => back(a), { about: a.account }),
            button(t("server.linked-servers.giveup"), () => giveUp(a), { about: a.account, kind: "danger" }),
          ],
      },
      mailView,
    ),
  );
}

const keptFor = (rows) =>
  section(
    t("server.linked-servers.kept"),
    { about: t("server.linked-servers.keptabout") },
    table(
      {
        name: t("server.linked-servers.kept"),
        rows,
        columns: [
          { name: t("server.linked-servers.account"), value: (a) => a.account, show: (a) => code(a.account) },
          { name: t("server.linked-servers.domain"), value: (a) => a.domain, wide: true },
          { name: t("server.linked-servers.for"), value: (a) => a.host },
        ],
      },
      keptView,
    ),
  );

function move(able) {
  ask({
    title: t("server.linked-servers.move"),
    text: t("server.linked-servers.movetext"),
    fields: [
      { name: "user", label: t("server.linked-servers.account"), kind: "code", required: true },
      { name: "mail_node_alias", label: t("server.linked-servers.at"), kind: "select", options: able },
    ],
    submit: t("server.linked-servers.move"),
    run: async (v) => {
      await whm("modifyacct", v);
      say(t("server.linked-servers.moved", { user: v.user, name: v.mail_node_alias }));
      return servers.reload;
    },
  });
}

function back(a) {
  ask({
    title: t("server.linked-servers.backtitle", { user: a.account }),
    text: t("server.linked-servers.backtext", { name: a.alias }),
    submit: t("server.linked-servers.back"),
    run: async () => {
      await whm("modifyacct", { user: a.account, mail_node_alias: ".local" });
      say(t("server.linked-servers.isback", { user: a.account }));
      return servers.reload;
    },
  });
}

function giveUp(a) {
  ask({
    title: t("server.linked-servers.giveuptitle", { name: a.alias, user: a.account }),
    text: t("server.linked-servers.giveuptext", { name: a.alias }),
    submit: t("server.linked-servers.giveup"),
    danger: true,
    run: async () => {
      await whm("force_dedistribution_from_node", { node_alias: a.alias, user: a.account });
      say(t("server.linked-servers.gaveup", { user: a.account }));
      return servers.reload;
    },
  });
}

const work = (s) => ("Mail" in s.worker_capabilities ? t("server.linked-servers.mail") : t("server.linked-servers.nothing"));

const login = (s = {}) => [
  { name: "hostname", label: t("server.linked-servers.host"), kind: "code", required: true, value: s.hostname, hint: t("server.linked-servers.hosthint") },
  { name: "username", label: t("server.linked-servers.user"), kind: "code", required: true, value: s.username ?? "root" },
  { name: "api_token", label: t("server.linked-servers.token"), kind: "password", autocomplete: "off", required: !s.alias, hint: t(s.alias ? "server.linked-servers.keephint" : "server.linked-servers.tokenhint") },
];

function link() {
  ask({
    title: t("server.linked-servers.add"),
    text: t("server.linked-servers.addtext"),
    fields: [
      { name: "alias", label: t("server.linked-servers.alias"), required: true, most: 50, pattern: "[A-Za-z0-9_\\-]+", hint: t("server.linked-servers.aliashint") },
      ...login(),
      { name: "skip_tls_verification", label: t("server.linked-servers.skip"), kind: "checkbox", hint: t("server.linked-servers.skiphint") },
    ],
    submit: t("server.linked-servers.add"),
    run: async (v) => {
      await whm("link_server_node_with_api_token", { ...v, skip_tls_verification: v.skip_tls_verification ? 1 : 0 });
      say(t("server.linked-servers.added", { name: v.alias }));
      return servers.reload;
    },
  });
}

function change(s) {
  const same = s.tls_verified ? "0" : "";
  ask({
    title: t("server.linked-servers.changetitle", { name: s.alias }),
    fields: [
      ...login(s),
      {
        name: "skip_tls_verification",
        label: t("server.linked-servers.certificate"),
        kind: "select",
        value: same,
        options: [!s.tls_verified && ["", t("server.linked-servers.keepkey")], ["0", t("server.linked-servers.verify")], ["1", t("server.linked-servers.newkey")]].filter(Boolean),
      },
    ],
    submit: t("server.linked-servers.save"),
    run: async (v) => {
      await whm("update_linked_server_node", { alias: s.alias, ...v });
      say(t("server.linked-servers.saved", { name: s.alias }));
      return servers.reload;
    },
  });
}

function unlink(s) {
  ask({
    title: t("server.linked-servers.removetitle", { name: s.alias }),
    text: t("server.linked-servers.removetext"),
    fields: [{ name: "expire", label: t("server.linked-servers.expire"), kind: "checkbox", value: true, hint: t("server.linked-servers.expirehint") }],
    submit: t("server.linked-servers.remove"),
    danger: true,
    run: async (v) => {
      const { reason } = await whm("unlink_server_node", { alias: s.alias, handle_api_token: v.expire ? "expire_24h" : "leave" });
      say([t("server.linked-servers.removed", { name: s.alias }), reason !== "OK" && reason].filter(Boolean).join(" "));
      return servers.reload;
    },
  });
}

show(servers);
