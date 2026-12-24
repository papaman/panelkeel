import { badge, button, code, dateOf, el, explain, many, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, main, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { chosenPrivileges, privilegeFields } from "../shared/privileges.js";
import { endOfDay, expiry, expiryField, nameField, revealToken } from "../shared/tokens.js";

const view = memory();
let privileges;

const list = area(async () => {
  const [tokens, mine] = await Promise.all([whm("api_token_list"), whm("myprivs")]);
  privileges = Object.entries(mine.data.privileges[0]).filter(([, on]) => on).map(([name]) => name).sort();
  return section(
    t("tokens.list"),
    { about: t("server.tokens.about2"), actions: button(t("tokens.create"), create, { kind: "main" }) },
    table(
      {
        name: t("tokens.list"),
        rows: Object.values(tokens.data.tokens),
        empty: empty(t("server.tokens.none")),
        find: t("tokens.find"),
        columns: [
          { name: t("tokens.label"), value: (k) => k.name, show: (k) => code(k.name) },
          { name: t("server.tokens.may"), value: (k) => Object.keys(k.acls).join(" "), show: allowed, wide: true },
          { name: t("server.tokens.from"), value: (k) => (k.whitelist_ips ?? []).join(" "), show: from },
          { name: t("tokens.made"), value: (k) => k.create_time, show: (k) => dateOf(k.create_time) },
          { name: t("tokens.expires"), value: (k) => k.expires_at ?? Infinity, show: expiry },
        ],
        actions: (k) => button(t("tokens.revoke"), () => revoke(k.name), { about: k.name, kind: "danger" }),
      },
      view,
    ),
  );
});

function allowed(token) {
  const names = Object.keys(token.acls);
  if (names.includes("all")) return badge("warn", t("server.tokens.everything"));
  const items = el("ul", { class: "plain" }, names.map((n) => el("li", { title: explain("privileges", n) || null }, code(n))));
  return names.length > 4 ? el("details", {}, el("summary", {}, many("server.tokens.count", names.length)), items) : items;
}

function from(token) {
  const all = token.whitelist_ips ?? [];
  return all.length ? el("ul", { class: "plain" }, all.map((ip) => el("li", {}, code(ip)))) : t("server.tokens.anywhere");
}

function create() {
  ask({
    title: t("tokens.create"),
    fields: [
      nameField(),
      ...privilegeFields(privileges),
      { name: "addresses", label: t("server.tokens.addresses"), kind: "textarea", rows: 3, hint: t("server.tokens.addresseshint") },
      expiryField(),
    ],
    submit: t("tokens.create"),
    run: async (v) => {
      const acl = chosenPrivileges(v);
      // Without privileges the token would get all of the caller's.
      if (!acl.length) throw new Error(t("server.tokens.choose"));
      const { data } = await whm("api_token_create", {
        token_name: v.name,
        acl,
        expires_at: endOfDay(v.expires),
        whitelist_ip: v.addresses.split(/[\s,]+/).filter(Boolean),
      });
      return async () => {
        revealToken(data.name, data.token, `Authorization: whm ${main.dataset.user}:${t("tokens.placeholder")}`);
        await list.reload();
      };
    },
  });
}

function revoke(name) {
  ask({
    title: t("tokens.revoketitle", { name }),
    text: t("tokens.revoketext"),
    submit: t("tokens.revoke"),
    danger: true,
    run: async () => {
      await whm("api_token_revoke", { token_name: name });
      say(t("tokens.revoked", { name }));
      return list.reload;
    },
  });
}

show(list);
