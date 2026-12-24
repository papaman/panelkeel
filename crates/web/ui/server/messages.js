import { badge, button, el, explain, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";
import { table } from "../kit/table.js";

const LEVELS = ["High", "Medium", "Low", "Disabled"];
const LEVEL_TEXTS = {
  High: "server.messages.high",
  Medium: "server.messages.medium",
  Low: "server.messages.low",
  Disabled: "server.messages.disabled",
};

const contact = area(async () => {
  const now = (await whm("get_tweaksetting", { module: "Basic", key: "CONTACTEMAIL" })).data.tweaksetting.value;
  return [
    form({
      fields: [{ name: "email", label: t("server.messages.email"), kind: "email", value: now, hint: t("server.messages.emailhint") }],
      submit: t("server.messages.save"),
      run: async (v) => {
        await whm("set_tweaksetting", { module: "Basic", key: "CONTACTEMAIL", value: v.email });
        say(v.email ? t("server.messages.saved", { email: v.email }) : t("server.messages.none"));
        await contact.reload();
      },
    }),
    now && el("div", { class: "row" }, button(t("server.messages.test"), async () => {
      try {
        say((await whm("panelkeel_send_test_message")).data.note);
      } catch (error) {
        say(error.message, "bad");
      }
    })),
  ];
});

/** What a message is about, or its two names if there is no text for it. */
const about = (e) => explain("events", `${e.app}-${e.event}`) || `${e.app} ${e.event}`;

const events = area(async () => {
  const all = (await whm("get_all_contact_importances")).data.importances;
  return table({
    name: t("server.messages.which"),
    rows: all,
    empty: t("server.messages.noevents"),
    columns: [
      { name: t("server.messages.subject"), value: about },
      { name: t("server.messages.level"), value: (e) => t(LEVEL_TEXTS[e.name]), show: (e) => badge(e.importance ? "good" : "info", t(LEVEL_TEXTS[e.name])) },
    ],
    actions: (e) => button(t("server.messages.change"), () => change(e), { about: about(e) }),
  });
});

function change(e) {
  ask({
    title: about(e),
    fields: [{ name: "importance", label: t("server.messages.level"), kind: "select", options: LEVELS.map((l) => [l, t(LEVEL_TEXTS[l])]), value: e.name, hint: t("server.messages.levelhint") }],
    submit: t("server.messages.save"),
    run: async (v) => {
      await whm("set_application_contact_event_importance", { app: e.app, event: e.event, importance: v.importance });
      say(t("server.messages.changed", { about: about(e) }));
      return events.reload;
    },
  });
}

show(contact, section(t("server.messages.which"), {}, events));
