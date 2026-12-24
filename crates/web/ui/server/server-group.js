import { button, code, el, many, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask, show as window } from "../kit/dialog.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();

const members = area(async () => {
  const { data } = await whm("list_configclusterservers");
  const rows = Object.entries(data).map(([name, about]) => ({ name, ...about }));
  const adds = () => button(t("server.server-group.add"), () => edit(), { kind: "main" });
  return table(
    {
      name: t("server.server-group.name"),
      rows,
      empty: empty(t("server.server-group.none"), adds()),
      create: el("div", { class: "row" }, adds(), button(t("server.server-group.sendall"), () => send())),
      columns: [
        { name: t("server.server-group.server"), value: (m) => m.name, show: (m) => code(m.name), wide: true },
        { name: t("server.server-group.user"), value: (m) => m.user },
        { name: t("server.server-group.signature"), value: (m) => m.signature, show: (m) => code(m.signature), wide: true },
      ],
      actions: (m) => [
        button(t("server.server-group.send"), () => send(m.name), { about: m.name }),
        button(t("server.server-group.change"), () => edit(m), { about: m.name }),
        button(t("server.server-group.remove"), () => remove(m), { about: m.name, kind: "danger" }),
      ],
    },
    view,
  );
});

function edit(m) {
  ask({
    title: m ? t("server.server-group.changetitle", { name: m.name }) : t("server.server-group.add"),
    text: t("server.server-group.addtext"),
    fields: [
      !m && { name: "name", label: t("server.server-group.server"), kind: "code", required: true, hint: t("server.server-group.serverhint") },
      { name: "user", label: t("server.server-group.user"), kind: "code", required: true, value: m?.user ?? "root" },
      { name: "key", label: t("server.server-group.key"), kind: "password", autocomplete: "off", required: !m, hint: t(m ? "server.server-group.keephint" : "server.server-group.keyhint") },
      { name: "tls_fingerprint", label: t("server.server-group.fingerprint"), kind: "code", hint: t("server.server-group.fingerprinthint") },
    ].filter(Boolean),
    submit: t(m ? "server.server-group.save" : "server.server-group.add"),
    run: async (v) => {
      await whm(m ? "update_configclusterserver" : "add_configclusterserver", { name: m?.name, ...v });
      say(t("server.server-group.saved", { name: m?.name ?? v.name }));
      return members.reload;
    },
  });
}

function remove(m) {
  ask({
    title: t("server.server-group.removetitle", { name: m.name }),
    text: t("server.server-group.removetext"),
    submit: t("server.server-group.remove"),
    danger: true,
    run: async () => {
      await whm("delete_configclusterserver", { name: m.name });
      say(t("server.server-group.removed", { name: m.name }));
      return members.reload;
    },
  });
}

function send(name) {
  ask({
    title: name ? t("server.server-group.sendtitle", { name }) : t("server.server-group.sendall"),
    text: t("server.server-group.sendtext"),
    submit: t("server.server-group.send"),
    run: async () => {
      const { servers } = (await whm("panelkeel_push_settings", { name })).data;
      return () => window({ title: t("server.server-group.result"), content: servers.map(result) });
    },
  });
}

const result = (s) =>
  el(
    "div",
    { class: `note ${s.problem ? "bad" : "good"}` },
    el("p", {}, el("strong", {}, s.name)),
    el("p", {}, s.problem || (s.changed.length ? many("server.server-group.changed", s.changed.length) : t("server.server-group.same"))),
    s.changed.length > 0 && el("p", {}, code(s.changed.join(", "))),
    s.unknown.length > 0 && el("p", {}, t("server.server-group.unknown"), " ", code(s.unknown.join(", "))),
  );

show(members);
