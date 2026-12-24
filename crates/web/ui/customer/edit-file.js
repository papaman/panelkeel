import { el, link, t } from "../kit/dom.js";
import { screenAt } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, query, show } from "../kit/screen.js";
import { openText } from "../shared/file-text.js";

const dir = query("dir");
const file = query("file");
const path = dir ? `${dir}/${file}` : file;

let unsaved = false;
addEventListener("beforeunload", (event) => unsaved && event.preventDefault());

show(area(async () => {
  const opened = await openText(dir, file);
  const input = el("textarea", { name: "content", spellcheck: "false", autocapitalize: "none", autocomplete: "off", "aria-label": t("customer.edit-file.text", { name: path }) });
  input.value = opened.text;
  input.addEventListener("input", () => (unsaved = true));
  const made = form({
    fields: [input, el("p", { class: "hint" }, t("customer.edit-file.charset", { name: opened.charset }))],
    submit: t("customer.edit-file.save"),
    run: () => opened.save(input.value, () => (unsaved = false)),
  });
  made.classList.add("editor");
  const back = link(t("customer.edit-file.back"), screenAt("files", dir ? { dir } : {}));
  return [el("p", {}, back, " ", el("code", {}, path)), made];
}));
