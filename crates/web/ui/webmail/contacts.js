import { t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";

const all = area(async () => {
  const me = await uapi("PanelKeelWebmail/get_profile");
  return section(
    t("webmail.contacts.addresses"),
    { about: t("webmail.contacts.addressesabout") },
    form({
      fields: [
        { name: "first", label: t("webmail.contacts.first"), kind: "email", value: me.contacts[0], hint: t("webmail.contacts.hint") },
        { name: "second", label: t("webmail.contacts.second"), kind: "email", value: me.contacts[1] },
        { name: "sign_in", label: t("webmail.contacts.signin"), kind: "checkbox", value: me.sign_in === 1, hint: t("webmail.contacts.signinhint") },
        { name: "known_network", label: t("webmail.contacts.known"), kind: "checkbox", value: me.known_network === 1 },
        { name: "password", label: t("webmail.contacts.password"), kind: "password", required: true },
      ],
      submit: t("webmail.contacts.save"),
      run: async (v) => {
        const address = [v.first, v.second].filter(Boolean);
        await uapi("PanelKeelWebmail/set_contacts", { password: v.password, address, sign_in: Number(v.sign_in), known_network: Number(v.known_network) });
        say(t("webmail.contacts.saved"));
        await all.reload();
      },
    }),
  );
});

show(all);
