// How full something is, drawn like the draught marks on a hull: a scale, and a line it must not pass.
import { el, t } from "./dom.js";

/** The part in use from which a limit deserves a warning. */
export const HIGH = 0.9;

/** The scale alone. The words beside it must say the same, because screen readers skip it. */
export function scale(used, most) {
  const part = most > 0 ? Math.min(used / most, 1) : 1;
  const fill = el("span", { class: "fill" });
  // Set by script: the policy forbids styles in the markup.
  fill.style.setProperty("--part", part);
  return el("span", { class: `scale ${level(used, most)}`, "aria-hidden": "true" }, fill);
}

/** A part of the largest value, to compare the rows of a list. It has no limit. */
export function bar(value, most) {
  if (!value) return "";
  const fill = el("span", { class: "fill" });
  fill.style.setProperty("--part", value / most);
  return el("span", { class: "scale bar", "aria-hidden": "true" }, fill);
}

const level = (used, most) => (used >= most ? "bad" : used >= most * HIGH ? "warn" : "");

/** One thing with a limit. `most` is null for unlimited, `format` writes an amount. */
export function gauge(name, used, most, format) {
  const left = () => (used >= most ? t("kit.full") : t("kit.free", { amount: format(most - used) }));
  return measure(
    name,
    [format(used), el("small", {}, ` ${most === null ? t("kit.nolimit") : t("kit.outof", { most: format(most) })}`)],
    most !== null && scale(used, most),
    most !== null && el("p", { class: `hint ${level(used, most)}` }, left()),
  );
}

/** One value of the overview, with what explains it. */
export function measure(name, value, ...more) {
  return el("div", { class: "measure" }, el("h2", {}, name), el("p", { class: "value" }, value), ...more);
}

export const measures = (...all) => el("div", { class: "measures" }, all);
