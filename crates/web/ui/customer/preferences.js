import { button, code, el, facts, may, note, t } from "../kit/dom.js";
import { uapi, uapiWithNotes } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";

async function addresses() {
  const names = { "name-0": "contact_email", "name-1": "contact_email_2" };
  const all = await uapi("Variables/get_user_information", names);
  return [all.contact_email, all.contact_email_2].filter(Boolean);
}

/** The API takes a list as a value for each entry. */
const list = (name, values) => Object.fromEntries(values.map((v, i) => [`${name}-${i}`, v]));

const contacts = area(async () => {
  const now = await addresses();
  return [
    now.length
      ? facts(now.map((a, i) => [t(i ? "customer.preferences.second" : "customer.preferences.first"), code(a)]))
      : empty(t("customer.preferences.noaddress")),
    el("div", { class: "row" },
      button(t("customer.preferences.changeaddresses"), () => change(now), { kind: now.length ? "" : "main" }),
      now.length > 0 && button(t("customer.preferences.removeaddresses"), () => remove(now), { kind: "danger" })),
  ];
});

const password = { name: "password", label: t("customer.preferences.password"), kind: "password", required: true, hint: t("customer.preferences.passwordhint") };

function change(now) {
  ask({
    title: t("customer.preferences.changeaddresses"),
    text: now.length > 0 && t("customer.preferences.changetext"),
    fields: [
      { name: "first", label: t("customer.preferences.first"), kind: "email", required: true, value: now[0] },
      { name: "second", label: t("customer.preferences.second"), kind: "email", value: now[1] },
      password,
    ],
    submit: t("customer.preferences.save"),
    run: async (v) => {
      const next = [v.first, v.second].filter(Boolean);
      await uapi("ContactInformation/set_email_addresses", { ...list("old_address", now), ...list("address", next), password: v.password });
      say(t("customer.preferences.addressessaved"));
      return contacts.reload;
    },
  });
}

function remove(now) {
  ask({
    title: t("customer.preferences.removetitle"),
    text: t("customer.preferences.removetext"),
    fields: [password],
    submit: t("customer.preferences.removeaddresses"),
    danger: true,
    run: async (v) => {
      await uapi("ContactInformation/unset_email_addresses", { ...list("old_address", now), password: v.password });
      say(t("customer.preferences.removed"));
      return contacts.reload;
    },
  });
}

const messages = area(async () => {
  const { data, warnings } = await uapiWithNotes("ContactInformation/get_notification_preferences");
  return [
    ...(warnings ?? []).map((w) => note("warn", el("p", {}, w))),
    form({
      fields: data.map((n) => ({ name: n.name, label: n.descp, kind: "checkbox", value: Boolean(n.enabled) })),
      submit: t("customer.preferences.save"),
      run: async (v) => {
        const preferences = Object.fromEntries(data.map((n) => [n.name, v[n.name] ? 1 : 0]));
        await uapi("ContactInformation/set_notification_preferences", { preferences: JSON.stringify(preferences) });
        say(t("customer.preferences.messagessaved"));
      },
    }),
  ];
});

const language = area(async () => {
  const [now, all] = await Promise.all([uapi("Locale/get_attributes"), uapi("Locale/list_locales")]);
  if (all.length === 1) return el("p", {}, t("customer.preferences.onelanguage", { name: all[0].local_name }));
  return form({
    fields: [{ name: "locale", label: t("customer.preferences.language"), kind: "select", value: now.locale, options: all.map((l) => [l.locale, l.local_name]) }],
    submit: t("customer.preferences.save"),
    run: async (v) => {
      await uapi("Locale/set_locale", v);
      location.reload();
    },
  });
});

show(
  may("updatecontact") && section(t("customer.preferences.contacts"), { about: t("customer.preferences.contactsabout") }, contacts),
  may("updatecontact") && section(t("customer.preferences.messages"), { about: t("customer.preferences.messagesabout") }, messages),
  may("setlang") && section(t("customer.preferences.language"), {}, language),
);
