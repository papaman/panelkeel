import { may, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, show } from "../kit/screen.js";

const page = area(async () => {
  const now = (await whm("panelkeel_news")).data;
  return form({
    fields: [
      { name: "customers", label: t("server.news.customers"), kind: "textarea", rows: 8, value: now.customers, hint: t("server.news.customershint") },
      may("all") && { name: "resellers", label: t("server.news.resellers"), kind: "textarea", rows: 8, value: now.resellers, hint: t("server.news.resellershint") },
    ],
    submit: t("websites.save"),
    run: async (v) => {
      // Whoever cannot write to resellers sends their text back as it is.
      await whm("panelkeel_set_news", { resellers: now.resellers, ...v });
      say(t("server.news.saved"));
      await page.reload();
    },
  });
});

show(page);
