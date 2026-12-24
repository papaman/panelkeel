// Both first pages: the search in the overview, and what needs attention.
import { el, icon, link, many } from "./dom.js";

/** Filters the tools while typing. Enter opens the only one that is left. */
export function searchTools() {
  const input = document.getElementById("find");
  const found = document.getElementById("found");
  const tools = [...document.querySelectorAll(".overview li")];
  const search = () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    for (const tool of tools) {
      const text = `${tool.dataset.words} ${tool.textContent}`.toLowerCase();
      tool.hidden = !words.every((w) => text.includes(w));
    }
    for (const group of document.querySelectorAll(".overview section")) {
      group.hidden = !group.querySelector("li:not([hidden])");
    }
    const left = tools.filter((tool) => !tool.hidden);
    found.replaceChildren(words.length ? many("kit.tools", left.length) : "");
    return left;
  };
  input.addEventListener("input", search);
  input.addEventListener("keydown", (event) => {
    const left = event.key === "Enter" && input.value.trim() ? search() : [];
    if (left.length === 1) left[0].querySelector("a").click();
  });
  if (input.value) search();
}

/** Things to do, each with the screen where it is done. Nothing if there are none. */
export function attention(title, items) {
  const rows = items.filter(Boolean).map(([text, name, href]) => el("li", {}, el("p", {}, text), link(name, href)));
  return rows.length > 0 && el("section", { class: "attention" }, icon("alert"), el("h2", {}, title), el("ul", {}, rows));
}

/** What is worth knowing but seldom changes, next to the tools. */
export function beside(title, ...content) {
  document.getElementById("beside").replaceChildren(el("h2", {}, title), ...content);
}
