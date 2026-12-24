import { el, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { section, show } from "../kit/screen.js";

const done = (about, ...more) => {
  const message = section(t("server.root-password.done"), { about }, ...more);
  message.tabIndex = -1;
  show(message);
  message.focus();
};

show(
  form({
    fields: [
      {
        name: "which",
        label: t("server.root-password.which"),
        kind: "select",
        options: [
          ["panel", t("server.root-password.panel")],
          ["server", t("server.root-password.server")],
        ],
        hint: t("server.root-password.whichhint"),
      },
      { name: "password", label: t("kit.newpassword"), kind: "newpassword", required: true, least: 12, hint: t("server.root-password.hint") },
      { name: "sure", label: t("server.root-password.sure"), kind: "checkbox", required: true },
    ],
    submit: t("server.root-password.change"),
    run: async ({ which, password }) => {
      if (which === "panel") {
        await whm("passwd", { user: "root", password });
        return done(t("server.root-password.donepanel"));
      }
      const { opens_panel } = await whm("panelkeel_set_root_password", { password });
      if (!opens_panel) return done(t("server.root-password.doneserver"));
      // The change ended this session as well, so nothing else here can work.
      const next = el("a", { class: "button main", href: "/login/" }, t("kit.signedout.go"));
      done(t("server.root-password.doneabout"), el("div", { class: "row" }, next));
    },
  }),
);
