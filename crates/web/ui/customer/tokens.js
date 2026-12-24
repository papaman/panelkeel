import { badge, button, code, dateOf, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, main, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { endOfDay, expiry, expiryField, nameField, revealToken } from "../shared/tokens.js";

const view = memory();
const list = area(async () =>
  section(
    t("tokens.list"),
    { about: t("customer.tokens.about2"), actions: button(t("tokens.create"), create, { kind: "main" }) },
    table(
      {
        name: t("tokens.list"),
        rows: await uapi("Tokens/list"),
        empty: empty(t("customer.tokens.none")),
        find: t("tokens.find"),
        columns: [
          { name: t("tokens.label"), value: (k) => k.name, show: (k) => code(k.name) },
          { name: t("customer.tokens.may"), value: (k) => t(k.readonly ? "customer.tokens.read" : "customer.tokens.full"), show: (k) => badge(k.readonly ? "info" : "warn", t(k.readonly ? "customer.tokens.read" : "customer.tokens.full")) },
          { name: t("tokens.made"), value: (k) => k.create_time, show: (k) => dateOf(k.create_time) },
          { name: t("tokens.expires"), value: (k) => k.expires_at ?? Infinity, show: expiry },
        ],
        actions: (k) => [
          button(t("tokens.rename"), () => rename(k.name), { about: k.name }),
          button(t("tokens.revoke"), () => revoke(k.name), { about: k.name, kind: "danger" }),
        ],
      },
      view,
    ),
  ),
);

function create() {
  ask({
    title: t("tokens.create"),
    fields: [
      nameField(),
      { name: "readonly", label: t("customer.tokens.readonly"), kind: "checkbox", hint: t("customer.tokens.readonlyhint") },
      expiryField(),
    ],
    submit: t("tokens.create"),
    run: async (v) => {
      const made = await uapi("Tokens/create_full_access", { name: v.name, expires_at: endOfDay(v.expires), readonly: v.readonly ? 1 : 0 });
      return async () => {
        revealToken(v.name, made.token, `Authorization: cpanel ${main.dataset.user}:${t("tokens.placeholder")}`);
        await list.reload();
      };
    },
  });
}

function rename(name) {
  ask({
    title: t("tokens.renametitle", { name }),
    text: t("tokens.renametext"),
    fields: [nameField(name)],
    submit: t("tokens.rename"),
    run: async (v) => {
      await uapi("Tokens/rename", { name, new_name: v.name });
      say(t("tokens.renamed", { name: v.name }));
      return list.reload;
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
      await uapi("Tokens/revoke", { name });
      say(t("tokens.revoked", { name }));
      return list.reload;
    },
  });
}

show(list);
