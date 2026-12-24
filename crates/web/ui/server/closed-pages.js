import { badge, button, code, el, link, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";

const NAMES = {
  default: [t("server.closed-pages.default"), t("server.closed-pages.defaultabout")],
  suspended: [t("server.closed-pages.suspended"), t("server.closed-pages.suspendedabout")],
  traffic: [t("server.closed-pages.traffic"), t("server.closed-pages.trafficabout")],
};

const page = area(async () => {
  const { notices } = (await whm("panelkeel_notices")).data;
  return [
    el("p", { class: "about" }, t("server.closed-pages.tags"), " ", code("[% contact %]"), " ", code("[% contact.name %]"), " ", code("[% contact.url %]"), " ", code("[% data.protocol %]")),
    notices.map((n) => {
      const [name, about] = NAMES[n.notice];
      return section(
        name,
        { about, actions: [badge(n.original ? "info" : "good", t(n.original ? "server.closed-pages.original" : "server.closed-pages.own"))] },
        form({
          fields: [{ name: "text", label: t("server.closed-pages.text", { name }), kind: "textarea", rows: 12, value: n.text, required: true }],
          submit: t("websites.save"),
          run: async ({ text }) => {
            await whm("panelkeel_set_notice", { notice: n.notice, text });
            say(t("server.closed-pages.saved", { name }));
            await page.reload();
          },
        }),
        el("div", { class: "row" }, link(t("server.closed-pages.see"), screenAt("closed-page", { page: n.notice }), name), !n.original && button(t("server.closed-pages.revert"), () => revert(n.notice, name), { about: name })),
      );
    }),
  ];
});

function revert(notice, name) {
  ask({
    title: t("server.closed-pages.reverttitle", { name }),
    text: t("server.closed-pages.reverttext"),
    submit: t("server.closed-pages.revert"),
    danger: true,
    run: async () => {
      await whm("panelkeel_set_notice", { notice });
      say(t("server.closed-pages.reverted", { name }));
      return page.reload;
    },
  });
}

show(page);
