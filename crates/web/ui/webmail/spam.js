import { badge, button, facts, note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";
import { mailbox, mailHost, noServer } from "../shared/mail.js";

const all = area(async () => {
  const [host, s] = await Promise.all([mailHost(), uapi("Email/get_spam_settings", { account: mailbox })]);
  const own = s.spam_auto_delete === 1;
  // What the account deletes from everybody's mail counts here too.
  const [deletes, score] = own ? [true, s.spam_auto_delete_score] : [s.cpuser_spam_auto_delete === 1, s.cpuser_spam_auto_delete_score];
  const state = (yes) => (yes ? badge("good", t("customer.spam.on")) : badge("info", t("customer.spam.off")));
  return [
    noServer(host),
    section(
      t("customer.spam.filter"),
      { about: t("webmail.spam.filterabout") },
      facts([[t("customer.spam.state"), state(s.spam_enabled)], [t("customer.spam.box"), state(s.spam_box_enabled)]]),
      !s.spam_enabled && note("info", t("webmail.spam.isoff")),
    ),
    section(
      t("customer.spam.delete"),
      { about: t("customer.spam.deleteabout"), actions: own && button(t("customer.spam.deletestop"), stop) },
      facts([[t("customer.spam.state"), deletes ? badge("warn", t("customer.spam.deletes", { score })) : state(false)]]),
      deletes && !own && note("info", t("webmail.spam.byaccount")),
      form({
        fields: [{ name: "score", label: t("customer.spam.deletescore"), kind: "code", required: true, pattern: "[0-9]+(\\.[0-9])?", value: String(own ? score : deletes ? Math.max(1, score - 1) : 10) }],
        submit: t(own ? "customer.spam.save" : "customer.spam.deletestart"),
        kind: "",
        run: async (v) => {
          await uapi("Email/add_spam_filter", { account: mailbox, required_score: v.score });
          say(t("customer.spam.saved"));
          await all.reload();
        },
      }),
    ),
  ];
});

async function stop() {
  try {
    await uapi("Email/disable_spam_autodelete");
    say(t("customer.spam.saved"));
  } catch (error) {
    say(error.message, "bad");
  }
  await all.reload();
}

show(all);
