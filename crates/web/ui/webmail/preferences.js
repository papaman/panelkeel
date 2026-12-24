import { t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";

const all = area(async () => {
  const me = await uapi("PanelKeelWebmail/get_profile");
  const plus = me.address.replace("@", `+${t("webmail.preferences.example")}@`);
  return section(
    t("webmail.preferences.name"),
    {},
    form({
      fields: [
        { name: "inbox", label: t("webmail.preferences.inbox"), kind: "checkbox", value: me.open_inbox === 1, hint: t("webmail.preferences.inboxhint") },
        { name: "plus", label: t("customer.mailboxes.plus"), kind: "checkbox", value: me.auto_create === 1, hint: t("webmail.preferences.plushint", { address: plus }) },
      ],
      submit: t("webmail.preferences.save"),
      run: async ({ inbox, plus: folders }) => {
        await uapi("PanelKeelWebmail/set_open_inbox", { enabled: inbox ? 1 : 0 });
        if (folders !== (me.auto_create === 1)) {
          await uapi(folders ? "Email/enable_mailbox_autocreate" : "Email/disable_mailbox_autocreate", { email: me.login });
        }
        say(t("webmail.preferences.saved"));
        await all.reload();
      },
    }),
  );
});

show(all);
