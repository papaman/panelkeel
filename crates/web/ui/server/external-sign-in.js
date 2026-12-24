import { badge, button, code, el, facts, may, note, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { base64 } from "../shared/file.js";

const SERVICES = {
  cpaneld: t("server.external-sign-in.customers"),
  whostmgrd: t("server.external-sign-in.server"),
  webmaild: t("server.external-sign-in.webmail"),
};
const all = Object.keys(SERVICES);

const services = (now) => ({
  name: "service",
  label: t("server.external-sign-in.service"),
  kind: "select",
  value: now,
  options: [["", t("server.external-sign-in.every")], ...Object.entries(SERVICES)],
});
const chosen = (v) => (v.service ? [v.service] : all);

/** One after the other, so that an error says how far it came. */
async function forEach(p, which, call) {
  for (const service_name of which) await call({ provider_id: p.id, service_name });
}

const providers = area(async () => {
  const { data } = await whm("panelkeel_authentication_providers");
  return data.providers.map((p) => {
    const actions = [button(t("server.external-sign-in.setup"), () => setUp(p), { about: p.name })];
    if (!p.built_in) actions.push(button(t("server.external-sign-in.remove"), () => remove(p), { about: p.name, kind: "danger" }));
    return section(
      p.name,
      { actions },
      facts([
        [t("server.external-sign-in.id"), code(p.id)],
        [t("server.external-sign-in.issuer"), code(p.issuer)],
        [t("server.external-sign-in.returns"), el("ul", { class: "plain" }, p.redirect_uris.map((u) => el("li", {}, code(u))))],
      ]),
      table({
        name: t("server.external-sign-in.servicesof", { name: p.name }),
        rows: p.services,
        columns: [
          { name: t("server.external-sign-in.service"), value: (s) => SERVICES[s.service] },
          { name: t("server.external-sign-in.state"), value: state, show: (s) => badge(s.enabled ? "good" : "info", state(s)) },
          { name: t("server.external-sign-in.client"), value: (s) => s.client_id ?? "", show: (s) => (s.client_id ? code(s.client_id) : "") },
          { name: t("server.external-sign-in.button"), value: (s) => s.look.label },
        ],
        actions: (s) => [
          s.client_id && button(t(s.enabled ? "server.external-sign-in.off" : "server.external-sign-in.on"), () => turn(p, s), { about: SERVICES[s.service] }),
          button(t("server.external-sign-in.look"), () => look(p, s), { about: SERVICES[s.service] }),
        ],
      }),
    );
  });
});

function state(s) {
  if (s.enabled) return t("server.external-sign-in.ison");
  return t(s.client_id ? "server.external-sign-in.isoff" : "server.external-sign-in.isnew");
}

async function turn(p, s) {
  try {
    const call = s.enabled ? "disable_authentication_provider" : "enable_authentication_provider";
    await whm(call, { provider_id: p.id, service_name: s.service });
    say(t(s.enabled ? "server.external-sign-in.turnedoff" : "server.external-sign-in.turnedon", { name: p.name, service: SERVICES[s.service] }));
    await providers.reload();
  } catch (error) {
    say(error.message, "bad");
  }
}

function setUp(p) {
  ask({
    title: t("server.external-sign-in.setuptitle", { name: p.name }),
    text: t("server.external-sign-in.setuptext"),
    fields: [
      services(""),
      { name: "client", label: t("server.external-sign-in.client"), kind: "code", required: true, value: p.services.find((s) => s.client_id)?.client_id },
      { name: "secret", label: t("server.external-sign-in.secret"), kind: "password", autocomplete: "new-password", required: true },
      { name: "on", label: t("server.external-sign-in.onnow"), kind: "checkbox", value: true },
    ],
    submit: t("server.external-sign-in.save"),
    run: async (v) => {
      const configurations = JSON.stringify({ client_id: v.client, client_secret: v.secret });
      await forEach(p, chosen(v), (which) => whm("set_provider_client_configurations", { ...which, configurations }));
      if (v.on) await forEach(p, chosen(v), (which) => whm("enable_authentication_provider", which));
      say(t("server.external-sign-in.saved", { name: p.name }));
      return providers.reload;
    },
  });
}

function look(p, s) {
  const color = (name, label, value) => ({ name, label, kind: "color", value: `#${value}` });
  ask({
    title: t("server.external-sign-in.looktitle", { name: p.name }),
    fields: [
      services(s.service),
      { name: "label", label: t("server.external-sign-in.label"), required: true, value: s.look.label, most: 100 },
      color("color", t("server.external-sign-in.color"), s.look.color),
      color("textcolor", t("server.external-sign-in.textcolor"), s.look.textcolor),
      { name: "icon", label: t("server.external-sign-in.icon"), kind: "file", hint: t("server.external-sign-in.iconhint") },
    ],
    submit: t("server.external-sign-in.save"),
    run: async (v) => {
      const set = { label: v.label, color: v.color, textcolor: v.textcolor };
      if (v.icon.length > 0) Object.assign(set, { icon: await base64(v.icon[0]), icon_type: v.icon[0].type });
      const configurations = JSON.stringify(set);
      await forEach(p, chosen(v), (which) => whm("set_provider_display_configurations", { ...which, configurations }));
      say(t("server.external-sign-in.saved", { name: p.name }));
      return providers.reload;
    },
  });
}

function add() {
  ask({
    title: t("server.external-sign-in.add"),
    text: t("server.external-sign-in.addtext"),
    fields: [
      { name: "name", label: t("server.external-sign-in.providername"), required: true, most: 100 },
      { name: "provider_id", label: t("server.external-sign-in.id"), kind: "code", required: true, pattern: "[a-z0-9._\\-]+", hint: t("server.external-sign-in.idhint") },
      { name: "issuer", label: t("server.external-sign-in.issuer"), kind: "url", required: true, hint: t("server.external-sign-in.issuerhint") },
    ],
    submit: t("server.external-sign-in.add"),
    run: async (v) => {
      await whm("panelkeel_add_authentication_provider", v);
      say(t("server.external-sign-in.added", { name: v.name }));
      return providers.reload;
    },
  });
}

function remove(p) {
  ask({
    title: t("server.external-sign-in.removetitle", { name: p.name }),
    text: t("server.external-sign-in.removetext"),
    submit: t("server.external-sign-in.remove"),
    danger: true,
    run: async () => {
      await whm("panelkeel_remove_authentication_provider", { provider_id: p.id });
      say(t("server.external-sign-in.removed", { name: p.name }));
      return async () => {
        await Promise.all([providers.reload(), links.reload()]);
      };
    },
  });
}

const checked = el("div", { role: "status" });
async function check() {
  checked.replaceChildren(el("p", { class: "wait" }, t("frame.wait")));
  try {
    const { data } = await whm("disable_failing_authentication_providers");
    const line = (p) => el("p", {}, t(p.disabled_services.length > 0 ? "server.external-sign-in.failsoff" : "server.external-sign-in.fails", { name: p.provider_name, why: p.provider_failure }));
    checked.replaceChildren(data.payload.length > 0 ? note("bad", data.payload.map(line)) : note("good", el("p", {}, t("server.external-sign-in.works"))));
    await providers.reload();
  } catch (error) {
    checked.replaceChildren(note("bad", el("p", {}, error.message)));
  }
}

const view = memory();
const links = area(async () => {
  const { data } = await whm("get_users_authn_linked_accounts");
  return table(
    {
      name: t("server.external-sign-in.links"),
      rows: data.username_linked_accounts,
      empty: empty(t("server.external-sign-in.nolinks")),
      find: t("server.external-sign-in.findlink"),
      columns: [
        { name: t("server.external-sign-in.user"), value: (l) => l.username },
        { name: t("server.external-sign-in.person"), value: (l) => l.preferred_username },
        { name: t("server.external-sign-in.provider"), value: (l) => l.provider_id },
        { name: t("server.external-sign-in.since"), value: (l) => l.link_time, show: (l) => timeOf(l.link_time) },
      ],
      actions: (l) => [button(t("server.external-sign-in.unlink"), () => unlink(l), { about: `${l.username} ${l.preferred_username}`, kind: "danger" })],
    },
    view,
  );
});

function unlink(l) {
  ask({
    title: t("server.external-sign-in.unlinktitle", { name: l.preferred_username, user: l.username }),
    text: t("server.external-sign-in.unlinktext"),
    submit: t("server.external-sign-in.unlink"),
    danger: true,
    run: async () => {
      const { username, provider_id, subject_unique_identifier } = l;
      await whm("unlink_user_authn_provider", { username, provider_id, subject_unique_identifier });
      say(t("server.external-sign-in.unlinked", { user: username }));
      return links.reload;
    },
  });
}

show(
  may("all") && [
    section(
      t("server.external-sign-in.providers"),
      {
        about: t("server.external-sign-in.providersabout"),
        actions: [button(t("server.external-sign-in.check"), check), button(t("server.external-sign-in.add"), add, { kind: "main" })],
      },
      checked,
    ),
    providers,
  ],
  section(t("server.external-sign-in.links"), { about: t("server.external-sign-in.linksabout") }, links),
);
