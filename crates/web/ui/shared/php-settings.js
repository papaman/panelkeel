// The settings of PHP: a list to change one by one, and the same as text.
import { badge, button, code, el, t } from "../kit/dom.js";
import { ask } from "../kit/dialog.js";
import { area, say } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

/** Empty lines, because an empty parameter would not be sent. */
const orEmpty = (text) => text || "\n";

/**
 * settings({
 *   list(), text(),         read
 *   set(directive), write(content),
 *   place(),                what they apply to, for the messages
 *   all,                    whether those of the server's administrator can be changed
 * })
 */
export function settings({ list, text, set, write, place, all }) {
  const view = memory();
  const open = (s) => all || s.php_ini_mode !== "PHP_INI_SYSTEM";
  const shown = (s) => (s.type === "boolean" ? t(s.value === "On" ? "websites.on" : "websites.off") : s.value);

  const box = area(async () =>
    table(
      {
        name: t("websites.settings"),
        rows: (await list()).directives,
        find: t("websites.findsetting"),
        create: button(t("websites.astext"), asText),
        columns: [
          { name: t("websites.setting"), value: (s) => `${s.key} ${s.info}`, show: (s) => [code(s.key), el("p", { class: "hint" }, s.info)], wide: true },
          { name: t("websites.value"), value: shown, show: (s) => (s.value === "" ? t("websites.nothing") : code(shown(s))) },
        ],
        actions: (s) => (open(s) ? button(t("websites.change"), () => change(s), { about: s.key }) : badge("info", t("websites.byserver"))),
      },
      view,
    ),
  );

  function change(s) {
    const value = { name: "value", label: s.key, hint: s.info, value: s.value };
    ask({
      title: t("websites.changetitle", { name: s.key }),
      text: t("websites.applies", { place: place() }),
      fields: [s.type === "boolean" ? { ...value, kind: "select", options: [["On", t("websites.on")], ["Off", t("websites.off")]] } : { ...value, kind: "code" }],
      submit: t("websites.save"),
      run: async (v) => {
        await set(`${s.key}:${v.value}`);
        say(t("websites.saved", { name: s.key, place: place() }));
        return box.reload;
      },
    });
  }

  async function asText() {
    let content;
    try {
      ({ content } = await text());
    } catch (error) {
      return say(error.message, "bad");
    }
    ask({
      title: t("websites.texttitle", { place: place() }),
      text: t("websites.texttext"),
      fields: [{ name: "content", label: t("websites.settings"), kind: "textarea", rows: 14, value: content, example: "memory_limit = 256M" }],
      submit: t("websites.save"),
      run: async (v) => {
        await write(orEmpty(v.content));
        say(t("websites.textsaved", { place: place() }));
        return box.reload;
      },
    });
  }

  return box;
}
