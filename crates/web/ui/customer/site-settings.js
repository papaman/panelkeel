import { badge, button, code, el, facts, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, section, show } from "../kit/screen.js";

const hotlinks = area(async () => {
  const h = await uapi("Mime/list_hotlinks");
  const on = h.state === "enabled";
  return [
    facts([
      [t("customer.site-settings.protection"), on ? badge("good", t("websites.on")) : badge("info", t("websites.off"))],
      on && [t("customer.site-settings.endings"), code(h.extensions)],
      on && [t("customer.site-settings.allowed"), el("ul", { class: "plain" }, h.urls.map((u) => el("li", {}, code(u))))],
      on && [t("customer.site-settings.instead"), code(h.redirect_url)],
      on && [t("customer.site-settings.direct"), t(h.allow_null ? "kit.yes" : "kit.no")],
    ]),
    el("div", { class: "row" },
      button(t(on ? "customer.site-settings.changeprotection" : "customer.site-settings.protect"), () => protect(h)),
      on && button(t("customer.site-settings.stop"), stop, { kind: "danger" })),
  ];
});

function protect(h) {
  ask({
    title: t("customer.site-settings.protecttitle"),
    text: t("customer.site-settings.protecttext"),
    fields: [
      { name: "urls", label: t("customer.site-settings.allowed"), kind: "textarea", value: h.urls.join("\n"), required: true, hint: t("customer.site-settings.allowedhint") },
      { name: "extensions", label: t("customer.site-settings.endings"), kind: "code", value: h.extensions, required: true, hint: t("customer.site-settings.endingshint") },
      { name: "redirect_url", label: t("customer.site-settings.instead"), kind: "code", value: h.redirect_url, required: true, hint: t("customer.site-settings.insteadhint") },
      { name: "allow_null", label: t("customer.site-settings.direct"), kind: "checkbox", value: Boolean(h.allow_null), hint: t("customer.site-settings.directhint") },
    ],
    submit: t("websites.save"),
    run: async (v) => {
      await uapi("Mime/add_hotlink", { ...v, allow_null: v.allow_null ? 1 : 0 });
      say(t("customer.site-settings.protected"));
      return hotlinks.reload;
    },
  });
}

function stop() {
  ask({
    title: t("customer.site-settings.stoptitle"),
    text: t("customer.site-settings.stoptext"),
    submit: t("customer.site-settings.stop"),
    danger: true,
    run: async () => {
      await uapi("Mime/delete_hotlink");
      say(t("customer.site-settings.stopped"));
      return hotlinks.reload;
    },
  });
}

show(section(t("customer.site-settings.hotlinks"), { about: t("customer.site-settings.hotlinksabout") }, hotlinks));
