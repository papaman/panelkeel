// Lists: search, sorting and paging in the browser, and rows that stack on small screens.
import { button, el, many, newId, number, t } from "./dom.js";
import { empty as emptyBox } from "./screen.js";

const PAGE = 50;
const compare = new Intl.Collator(document.documentElement.lang, { numeric: true, sensitivity: "base" });

/** What a list remembers when it is loaded again. With `inAddress`, also for the way back from another screen. */
export function memory({ sort = 0, down = false, inAddress = false } = {}) {
  const from = inAddress ? new URLSearchParams(location.search) : new URLSearchParams();
  return { text: from.get("find") ?? "", page: Math.max(0, Number(from.get("page") ?? 1) - 1) || 0, sort, down, inAddress };
}

function remember(state) {
  if (!state.inAddress) return;
  const now = new URLSearchParams(location.search);
  const set = (name, value) => (value ? now.set(name, value) : now.delete(name));
  set("find", state.text);
  set("page", state.page > 0 && state.page + 1);
  history.replaceState(null, "", `${location.pathname}${now.size ? `?${now}` : ""}`);
}

/**
 * table({
 *   name,      what the list is, for screen readers
 *   columns,   [{ name, value(row), show(row), sort(row), number, wide }]: `value` is searched,
 *              `show` is displayed, `sort` gives the order. Without the last two, `value` does it
 *   rows, empty, actions(row), find: label of the search field, filter: { label, options, test(row, option) },
 *   create,    the button that adds to the list, shown above it
 * }, memory())
 */
export function table({ name, columns, rows, actions, empty, find, filter, create }, state = memory()) {
  if (rows.length === 0) return empty instanceof Node ? empty : emptyBox(empty);
  const all = rows.map((row) => ({
    row,
    values: columns.map((c) => c.value(row)),
    order: columns.map((c) => (c.sort ?? c.value)(row)),
    text: columns.map((c) => c.value(row)).join("\n").toLowerCase(),
  }));
  const body = el("tbody", { role: "rowgroup" });
  const count = el("p", { class: "count", role: "status" });
  const pager = el("div", { class: "row pager" });
  const heads = columns.map((c, i) => {
    const sort = () => {
      state.down = state.sort === i && !state.down;
      state.sort = i;
      state.page = 0;
      draw();
    };
    const head = el("button", { type: "button", class: "sort", on: { click: sort } }, c.name);
    return el("th", { role: "columnheader", scope: "col", class: c.number && "number" }, head);
  });

  function line({ row, values }) {
    const cells = columns.map((c, i) => {
      const shown = c.show ? c.show(row) : String(values[i]);
      const kind = [c.number && "number", c.wide && "wide"].filter(Boolean).join(" ");
      const role = i === 0 ? "rowheader" : "cell";
      return el(i === 0 ? "th" : "td", { role, scope: i === 0 && "row", class: kind || null },
        el("span", { class: "label" }, c.name), el("div", {}, shown));
    });
    if (actions) cells.push(el("td", { role: "cell", class: "actions" }, el("div", { class: "row" }, actions(row))));
    return el("tr", { role: "row" }, cells);
  }

  function draw() {
    const words = state.text.toLowerCase().split(/\s+/).filter(Boolean);
    let found = all.filter((r) => words.every((w) => r.text.includes(w)));
    if (filter && state.option) found = found.filter((r) => filter.test(r.row, state.option));
    const by = state.sort;
    found.sort((a, b) => {
      const [x, y] = [a.order[by], b.order[by]];
      const order = typeof x === "number" && typeof y === "number" ? x - y : compare.compare(x, y);
      return state.down ? -order : order;
    });
    const pages = Math.max(1, Math.ceil(found.length / PAGE));
    state.page = Math.min(state.page, pages - 1);
    const from = state.page * PAGE;
    body.replaceChildren(...found.slice(from, from + PAGE).map(line));
    if (found.length === 0) {
      const cell = el("td", { role: "cell", colspan: columns.length + (actions ? 1 : 0) }, el("div", {}, t("kit.nothing")));
      body.append(el("tr", { role: "row", class: "nothing" }, cell));
    }
    heads.forEach((h, i) => {
      if (i === by) h.setAttribute("aria-sort", state.down ? "descending" : "ascending");
      else h.removeAttribute("aria-sort");
    });
    const total = many("kit.count", found.length);
    count.replaceChildren(pages > 1 ? t("kit.range", { from: number(from + 1), to: number(Math.min(from + PAGE, found.length)), total }) : total);
    const go = (by) => () => {
      state.page += by;
      draw();
      frame.scrollIntoView({ block: "start" });
      // The button that was used may be gone on the first or last page.
      if (!pager.contains(document.activeElement)) pager.querySelector("button")?.focus();
    };
    pager.replaceChildren(...[
      state.page > 0 && button(t("kit.previous"), go(-1)),
      state.page < pages - 1 && button(t("kit.next"), go(1)),
    ].filter(Boolean));
    remember(state);
  }

  const tools = [];
  if (find && (rows.length > 8 || state.text)) {
    const id = newId("find");
    const input = el("input", { type: "search", id, autocomplete: "off", spellcheck: "false" });
    input.value = state.text;
    input.addEventListener("input", () => {
      [state.text, state.page] = [input.value, 0];
      draw();
    });
    tools.push(el("div", { class: "field find" }, el("label", { for: id }, find), input));
  }
  if (filter) {
    const id = newId("filter");
    const input = el("select", { id }, filter.options.map(([v, text]) => el("option", { value: v, selected: v === state.option }, text)));
    input.addEventListener("change", () => {
      [state.option, state.page] = [input.value, 0];
      draw();
    });
    tools.push(el("div", { class: "field" }, el("label", { for: id }, filter.label), input));
  }
  if (create) tools.push(create);
  if (actions) heads.push(el("th", { role: "columnheader", scope: "col", class: "actions" }, el("span", { class: "hidden" }, t("kit.actions"))));
  const frame = el(
    "div",
    { class: "list" },
    tools.length > 0 && el("div", { class: "row tools-row" }, tools),
    el("table", { role: "table", "aria-label": name },
      el("thead", { role: "rowgroup" }, el("tr", { role: "row" }, heads)), body),
    el("div", { class: "row foot" }, count, pager),
  );
  draw();
  return frame;
}
