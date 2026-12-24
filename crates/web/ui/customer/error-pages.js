import { badge, button, code, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, section, show } from "../kit/screen.js";
import { table } from "../kit/table.js";
import { byDomain } from "../shared/domain-choice.js";

const TEXTS = {
  400: t("customer.error-pages.codes.400"),
  401: t("customer.error-pages.codes.401"),
  403: t("customer.error-pages.codes.403"),
  404: t("customer.error-pages.codes.404"),
  500: t("customer.error-pages.codes.500"),
};
const CODES = Object.keys(TEXTS);
/** What a new page begins with. */
const page = (title) => `<!doctype html>
<html lang="${document.documentElement.lang}">
<meta charset="utf-8">
<title>${title}</title>
<h1>${title}</h1>
<p><a href="/">${t("customer.error-pages.back")}</a></p>
</html>
`;
const file = (number) => `${number}.shtml`;

function website(dir) {
  const pages = area(async () => {
    const { files } = await uapi("Fileman/list_files", { dir, only_these_files: CODES.map(file).join(",") });
    const own = new Set(files.map((f) => f.file));
    return table({
      name: t("customer.error-pages.pages"),
      rows: CODES,
      columns: [
        { name: t("customer.error-pages.code"), value: (n) => n, show: code },
        { name: t("customer.error-pages.when"), value: (n) => TEXTS[n], wide: true },
        {
          name: t("customer.error-pages.page"),
          value: (n) => t(own.has(file(n)) ? "customer.error-pages.own" : "customer.error-pages.server"),
          show: (n) => (own.has(file(n)) ? badge("good", t("customer.error-pages.own")) : t("customer.error-pages.server")),
        },
      ],
      actions: (n) => [
        button(t(own.has(file(n)) ? "customer.error-pages.change" : "customer.error-pages.write"), () => edit(n, own.has(file(n))), { about: n }),
        own.has(file(n)) && button(t("customer.error-pages.delete"), () => remove(n), { about: n, kind: "danger" }),
      ].filter(Boolean),
    });
  });

  async function edit(number, exists) {
    let value = page(TEXTS[number]);
    try {
      if (exists) value = (await uapi("Fileman/get_file_content", { dir, file: file(number) })).content;
    } catch (error) {
      return say(error.message, "bad");
    }
    ask({
      title: t("customer.error-pages.edittitle", { code: number }),
      text: t("customer.error-pages.edittext"),
      fields: [{ name: "content", label: t("customer.error-pages.html"), kind: "textarea", value, required: true }],
      submit: t("websites.save"),
      run: async (v) => {
        await uapi("Fileman/save_file_content", { dir, file: file(number), content: v.content });
        say(t("customer.error-pages.saved", { code: number }));
        return pages.reload;
      },
    });
  }

  function remove(number) {
    ask({
      title: t("customer.error-pages.deletetitle", { code: number }),
      text: t("customer.error-pages.deletetext"),
      submit: t("customer.error-pages.delete"),
      danger: true,
      run: async () => {
        await uapi("Fileman/trash_file", { path: `${dir}/${file(number)}` });
        say(t("customer.error-pages.deleted", { code: number }));
        return pages.reload;
      },
    });
  }

  return pages;
}

show(
  section(
    t("customer.error-pages.pages"),
    { about: t("customer.error-pages.pagesabout") },
    area(async () => {
      const roots = new Map((await uapi("DomainLookup/getdocroots")).map((d) => [d.domain, d.docroot]));
      return byDomain([...roots.keys()], (domain) => website(roots.get(domain)));
    }),
  ),
);
