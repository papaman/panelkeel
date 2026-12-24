// Screens that change many accounts at once: which ones, and what became of each.
import { button, each, el, many, t } from "../kit/dom.js";
import { SignedOut } from "../kit/api.js";
import { show } from "../kit/dialog.js";
import { say } from "../kit/screen.js";

/**
 * The names that are ticked in a list. `box(name, text)` is what a row shows, `tools` stands above the list,
 * and `names()` gives the choice or says that there is none.
 */
export function choice(all) {
  const chosen = new Set();
  // A list draws its rows anew for each search and page, so only the last box of each name counts.
  const boxes = new Map();
  const count = el("p", { class: "hint", role: "status" });
  const tell = () => {
    count.replaceChildren(many("many.chosen", chosen.size));
    for (const [name, box] of boxes) box.checked = chosen.has(name);
  };
  const set = (name, on) => {
    chosen[on ? "add" : "delete"](name);
    tell();
  };
  const box = (name, text = name) => {
    const input = el("input", { type: "checkbox", checked: chosen.has(name), on: { change: () => set(name, input.checked) } });
    boxes.set(name, input);
    return el("label", { class: "choice" }, input, el("span", {}, text));
  };
  const every = (on) => () => {
    chosen.clear();
    if (on) all.forEach((name) => chosen.add(name));
    tell();
  };
  tell();
  return {
    box,
    tools: el("div", { class: "row" }, button(t("many.all"), every(true)), button(t("many.none"), every(false)), count),
    names: () => {
      if (!chosen.size) throw new Error(t("many.choose"));
      return [...chosen];
    },
  };
}

/** Does `work` for each name, says for how many it went well, and shows the reasons of the others. */
export async function forMany(names, work) {
  const results = await each(names, async (name) => {
    try {
      await work(name);
      return null;
    } catch (error) {
      if (error instanceof SignedOut) throw error;
      return [name, error.message];
    }
  });
  const failed = results.filter(Boolean);
  if (failed.length < names.length) say(many("many.done", names.length - failed.length));
  if (failed.length) {
    show({
      title: many("many.failed", failed.length),
      content: el("ul", { class: "plain" }, failed.map(([name, why]) => el("li", {}, el("strong", {}, name), `: ${why}`))),
    });
  }
}
