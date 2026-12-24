// What the screens about websites share: the names of PHP versions, and the choice of a website.
import { el, t } from "../kit/dom.js";
import { field } from "../kit/form.js";
import { query } from "../kit/screen.js";

/** “PHP 8.3” for the technical name `ea-php83`. */
export const phpName = (name) => name.replace(/^ea-php(\d)(\d+)$/, "PHP $1.$2");

/** Without its own choice, a website follows the server. */
export const follows = (website) => website.phpversion_source.some((s) => s.system_default);

/** The choices of a version, with the server's first. */
export const versionOptions = (versions, standard) => [
  ["inherit", t("websites.follow", { version: phpName(standard) })],
  ...versions.toReversed().map((v) => [v, phpName(v)]),
];

/** A list that decides what the screen shows. The address keeps the choice, so that it can be reloaded and linked. */
export function picker({ name, label, options, changed }) {
  const values = options.map((o) => (Array.isArray(o) ? o[0] : o));
  const wanted = query(name);
  const box = field({ name, label, kind: "select", options, value: values.includes(wanted) ? wanted : values[0] });
  const input = box.querySelector("select");
  input.addEventListener("change", () => {
    const now = new URLSearchParams(location.search);
    now.set(name, input.value);
    history.replaceState(null, "", `${location.pathname}?${now}`);
    changed();
  });
  return { box: el("div", { class: "row" }, box), value: () => input.value };
}
