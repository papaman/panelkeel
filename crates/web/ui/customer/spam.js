import { badge, button, el, facts, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";
import { mailHost, noServer } from "../shared/mail.js";

const all = area(async () => {
  const [host, s, p] = await Promise.all([mailHost(), uapi("Email/get_spam_settings"), uapi("SpamAssassin/get_user_preferences")]);
  const [on, box, deletes] = [s.spam_enabled, s.spam_box_enabled, s.spam_auto_delete];
  const state = (yes) => (yes ? badge("good", t("customer.spam.on")) : badge("info", t("customer.spam.off")));
  return [
    noServer(host),
    section(
      t("customer.spam.filter"),
      {
        about: t("customer.spam.filterabout"),
        actions: button(t(on ? "customer.spam.turnoff" : "customer.spam.turnon"), () => set(on ? "Email/disable_spam_assassin" : "Email/enable_spam_assassin", {}, on ? "customer.spam.nowoff" : "customer.spam.nowon"), { kind: on ? "" : "main" }),
      },
      facts([[t("customer.spam.state"), state(on)]]),
      form({
        fields: [{ name: "score", label: t("customer.spam.score"), kind: "code", required: true, pattern: "[0-9]+(\\.[0-9])?", value: String(p.required_score[0]), hint: t("customer.spam.scorehint") }],
        submit: t("customer.spam.save"),
        kind: "",
        run: ({ score }) => change("required_score", [score]),
      }),
    ),
    section(
      t("customer.spam.box"),
      {
        about: t("customer.spam.boxabout"),
        actions: button(t(box ? "customer.spam.boxstop" : "customer.spam.boxstart"), () => set(box ? "Email/disable_spam_box" : "Email/enable_spam_box", {}, box ? "customer.spam.boxoff" : "customer.spam.boxon")),
      },
      facts([[t("customer.spam.state"), state(box)]]),
      el("div", { class: "row" }, button(t("customer.spam.clear"), clear, { kind: "danger" })),
    ),
    section(
      t("customer.spam.delete"),
      {
        about: t("customer.spam.deleteabout"),
        actions: deletes ? button(t("customer.spam.deletestop"), () => set("Email/disable_spam_autodelete", {}, "customer.spam.deleteoff")) : null,
      },
      facts([[t("customer.spam.state"), deletes ? badge("warn", t("customer.spam.deletes", { score: s.spam_auto_delete_score })) : state(false)]]),
      form({
        fields: [{ name: "score", label: t("customer.spam.deletescore"), kind: "code", required: true, pattern: "[0-9]+(\\.[0-9])?", value: String(s.spam_auto_delete_score ?? 10) }],
        submit: t(deletes ? "customer.spam.save" : "customer.spam.deletestart"),
        kind: "",
        run: async ({ score }) => {
          await uapi("Email/add_spam_filter", { required_score: score });
          say(t("customer.spam.saved"));
          await all.reload();
        },
      }),
    ),
    section(
      t("customer.spam.senders"),
      { about: t("customer.spam.sendersabout") },
      form({
        fields: [
          { name: "allow", label: t("customer.spam.allow"), kind: "textarea", value: p.whitelist_from.join("\n"), hint: t("customer.spam.pattern") },
          { name: "block", label: t("customer.spam.block"), kind: "textarea", value: p.blacklist_from.join("\n") },
        ],
        submit: t("customer.spam.save"),
        kind: "",
        run: async ({ allow, block }) => {
          const list = (text) => text.split(/\s+/).filter(Boolean);
          await uapi("SpamAssassin/update_user_preference", { preference: "whitelist_from", value: list(allow) });
          await change("blacklist_from", list(block));
        },
      }),
    ),
  ];
});

async function change(preference, value) {
  await uapi("SpamAssassin/update_user_preference", { preference, value });
  say(t("customer.spam.saved"));
  await all.reload();
}

async function set(name, params, text) {
  try {
    await uapi(name, params);
    say(t(text));
  } catch (error) {
    say(error.message, "bad");
  }
  await all.reload();
}

function clear() {
  ask({
    title: t("customer.spam.cleartitle"),
    text: t("customer.spam.cleartext"),
    submit: t("customer.spam.clear"),
    danger: true,
    run: async () => {
      await uapi("SpamAssassin/clear_spam_box");
      say(t("customer.spam.cleared"));
    },
  });
}

show(all);
