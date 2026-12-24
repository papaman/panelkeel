import { el, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { form } from "../kit/form.js";
import { section, show } from "../kit/screen.js";

show(
  section(
    t("webmail.password.change"),
    { about: t("webmail.password.changeabout") },
    form({
      fields: [
        { name: "old", label: t("customer.password.current"), kind: "password", required: true },
        { name: "new", label: t("kit.newpassword"), kind: "newpassword", required: true, least: 5, hint: t("customer.password.hint") },
      ],
      submit: t("webmail.password.change"),
      run: async (v) => {
        await uapi("PanelKeelWebmail/change_password", { password: v.old, new_password: v.new });
        // The change ended this session as well, so nothing else here can work.
        const next = el("a", { class: "button main", href: "/login/" }, t("kit.signedout.go"));
        show(section(t("customer.password.done"), { about: t("webmail.password.doneabout") }, el("div", { class: "row" }, next)));
        next.focus();
      },
    }),
  ),
);
