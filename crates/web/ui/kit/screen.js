// The parts of a screen: sections, areas that load, and messages about what happened.
import { button, el, link, newId, note, t } from "./dom.js";
import { SignedOut } from "./api.js";

const root = document.getElementById("screen");
export const main = document.getElementById("main");
/** A value from the address, such as `zone` in `?zone=a.example`. Only data: anyone can write a link. */
export const query = (name) => new URLSearchParams(location.search).get(name) ?? "";

/** Replaces the “loading” line of the frame. */
export const show = (...content) => root.replaceChildren(...content.flat(Infinity).filter(Boolean));

export function section(title, { about, actions } = {}, ...content) {
  const id = newId("section");
  return el(
    "section",
    { "aria-labelledby": id },
    el("div", { class: "head" }, el("h2", { id }, title), actions && el("div", { class: "row" }, actions)),
    about && el("p", { class: "about" }, about),
    ...content,
  );
}

/**
 * A place whose content comes from the server. `load` returns the content.
 * `reload()` keeps the old content on the screen until the new one is there.
 */
export function area(load) {
  const box = el("div", { class: "area", tabindex: "-1", "aria-busy": "true" }, el("p", { class: "wait" }, t("frame.wait")));
  box.reload = async () => {
    box.setAttribute("aria-busy", "true");
    let content;
    try {
      content = await load();
    } catch (error) {
      if (error instanceof SignedOut) return;
      const again = button(t("kit.again"), () => box.reload());
      content = note("bad", el("p", { role: "alert" }, error.message), again);
    }
    // The element with the focus may be gone afterwards, and the keyboard must not start over.
    const had = box.contains(document.activeElement);
    box.replaceChildren(...[content].flat(Infinity).filter(Boolean));
    box.setAttribute("aria-busy", "false");
    if (had) box.focus({ preventScroll: true });
  };
  box.reload();
  return box;
}

/** The folders above this one. `steps` are pairs of a name and an address; the last is where the visitor is. */
export function path(label, steps) {
  const items = steps.map(([name, href], i) =>
    el("li", {}, i === steps.length - 1 ? el("span", { "aria-current": "page" }, name) : link(name, href)));
  return el("div", { role: "navigation", "aria-label": label }, el("ul", { class: "path" }, items));
}

/** What a list says when it is empty: what this is for, and how to begin. */
export const empty = (text, ...actions) => el("div", { class: "empty" }, el("p", {}, text), ...actions);

const messages = el("div", { class: "messages", role: "status" });
document.body.append(messages);

/** Says what was done. Stays until it is closed or something else happens. */
export function say(text, kind = "good") {
  const box = el("div", { class: `message ${kind}` }, el("p", {}, text), button(t("kit.close"), () => box.remove()));
  messages.replaceChildren(box);
}
