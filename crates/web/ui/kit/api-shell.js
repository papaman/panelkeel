// Tries functions of an API: choose one, give it values, see what it answers.
import { button, code, el, many, newId, note, number, t } from "./dom.js";
import { SignedOut } from "./api.js";
import { copyButton, field, problem } from "./form.js";
import { area, empty, section } from "./screen.js";
import { memory, table } from "./table.js";

const TYPES = [["contains", "apishell.contains"], ["begins", "apishell.begins"], ["eq", "apishell.equals"], ["gt", "apishell.greater"], ["lt", "apishell.less"]];
const METHODS = [["lexicographic", "apishell.lexicographic"], ["numeric", "apishell.numeric"], ["numeric_zero_as_max", "apishell.numeric_zero_as_max"], ["ipv4", "apishell.ipv4"]];

/** The longest list of records, which is what a table can show. */
function records(value, depth = 0) {
  if (Array.isArray(value) && value.length > 0 && value.every((v) => v && typeof v === "object" && !Array.isArray(v))) return value;
  if (!value || typeof value !== "object" || depth > 4) return null;
  const inside = Object.values(value).map((v) => records(v, depth + 1)).filter(Boolean);
  return inside.sort((a, b) => b.length - a.length)[0] ?? null;
}

function tree(name, value, open) {
  if (!value || typeof value !== "object") {
    return el("li", {}, code(name), ": ", el("span", { class: "code" }, value === "" ? t("apishell.empty") : String(value)));
  }
  const parts = Object.entries(value);
  if (parts.length === 0) return el("li", {}, code(name), ": ", t("apishell.empty"));
  const list = el("ul", { class: "tree" });
  const fill = () => list.childElementCount === 0 && list.append(...parts.map(([k, v]) => tree(k, v, false)));
  // An answer can have thousands of values, so they are made when somebody looks.
  if (open) fill();
  return el("li", {}, el("details", { open, on: { toggle: fill } }, el("summary", {}, code(name), ` ${many("apishell.items", parts.length)}`), list));
}

const VIEWS = {
  tree: [() => t("apishell.tree"), (answer) => el("ul", { class: "tree" }, Object.entries(answer).map(([k, v]) => tree(k, v, true)))],
  table: [() => t("apishell.table"), (answer) => {
    const rows = records(answer);
    if (!rows) return empty(t("apishell.notable"));
    const names = [...new Set(rows.flatMap((r) => Object.keys(r)))];
    const text = (v) => (v && typeof v === "object" ? JSON.stringify(v) : String(v ?? ""));
    return el("div", { class: "scroll", tabindex: "0", role: "region", "aria-label": t("apishell.table") },
      table({ name: t("apishell.answer"), rows, columns: names.map((name) => ({ name, value: (r) => text(r[name]) })) }, memory({ sort: -1 })));
  }],
  raw: [() => t("apishell.raw"), (answer) => el("pre", { tabindex: "0", "aria-label": t("apishell.raw") }, JSON.stringify(answer, null, 2))],
};

/**
 * `apis` are the APIs to choose from:
 * { name, functions: { NAME: ["needed*", "other"] }, columns: whether an answer can be cut to some fields,
 *   controls({ filter, sort, page, columns }): the names that this API has for them,
 *   call(function, values): the whole answer,
 *   address(function, values): where a program would send it,
 *   good(answer): whether it reports success }.
 */
export function apiShell(apis) {
  let api = apis[0];
  let view = "tree";
  let answered = null;
  const names = el("datalist", { id: newId("functions") });
  const documented = el("datalist", { id: newId("names") });
  const rows = el("div", { class: "area" });
  const { box, show } = problem();

  const chosen = el("input", { id: newId("function"), class: "code", list: names.id, required: true, autocomplete: "off", spellcheck: "false", autocapitalize: "none", on: { input: () => choose() } });
  const hint = el("p", { class: "hint", id: newId("hint") });
  chosen.setAttribute("aria-describedby", hint.id);

  function row(name = "", needed = false) {
    const key = el("input", { class: "code", list: documented.id, "aria-label": t("apishell.name"), autocomplete: "off", spellcheck: "false", autocapitalize: "none", readonly: needed });
    const value = el("input", { class: "code", "aria-label": t("apishell.value"), autocomplete: "off", spellcheck: "false", autocapitalize: "none", required: needed });
    key.value = name;
    const label = () => value.setAttribute("aria-label", key.value ? t("apishell.valueof", { name: key.value }) : t("apishell.value"));
    key.addEventListener("input", label);
    label();
    const made = el("div", { class: "row pair" }, key, value,
      needed ? el("span", { class: "hint" }, t("apishell.must")) : button(t("apishell.remove"), () => {
        made.remove();
        shown();
        more.focus();
      }, { about: name }));
    made.pair = () => [key.value.trim(), value.value];
    return made;
  }

  /** Values that were typed stay when another function has the same name for them. */
  function choose() {
    const params = api.functions[chosen.value];
    chosen.setCustomValidity(params ? "" : t("apishell.unknown"));
    if (params) {
      const old = new Map([...rows.children].map((r) => r.pair()).filter(([, v]) => v));
      rows.replaceChildren(...params.filter((p) => p.endsWith("*")).map((p) => row(p.slice(0, -1), true)));
      for (const r of rows.children) r.children[1].value = old.get(r.pair()[0]) ?? "";
      documented.replaceChildren(...params.filter((p) => !p.endsWith("*")).map((p) => el("option", { value: p })));
    }
    shown();
  }

  const more = button(t("apishell.add"), () => {
    const added = row();
    rows.append(added);
    added.firstChild.focus();
  });

  const option = ([value, key]) => [value, t(key)];
  const settings = el("details", {}, el("summary", {}, t("apishell.more")),
    field({ name: "filtercolumn", label: t("apishell.filtercolumn"), kind: "code" }),
    field({ name: "filtertype", label: t("apishell.filtertype"), kind: "select", options: TYPES.map(option) }),
    field({ name: "filterterm", label: t("apishell.filterterm") }),
    field({ name: "sortcolumn", label: t("apishell.sortcolumn"), kind: "code" }),
    field({ name: "sortmethod", label: t("apishell.sortmethod"), kind: "select", options: METHODS.map(option) }),
    field({ name: "reverse", label: t("apishell.reverse"), kind: "checkbox" }),
    field({ name: "start", label: t("apishell.start"), kind: "number", min: 0, hint: t("apishell.starthint") }),
    field({ name: "size", label: t("apishell.size"), kind: "number", min: 1, hint: t("apishell.sizehint") }));
  const columns = field({ name: "columns", label: t("apishell.columns"), kind: "code", hint: t("apishell.columnshint") });
  settings.append(columns);

  const address = el("pre", { tabindex: "0", "aria-label": t("apishell.address") });
  const data = el("pre", { tabindex: "0", "aria-label": t("apishell.call") });

  function values() {
    const now = Object.fromEntries(new FormData(form));
    const page = Boolean(now.start || now.size);
    return {
      ...Object.fromEntries([...rows.children].map((r) => r.pair()).filter(([name]) => name)),
      ...api.controls({
        filter: now.filtercolumn && { column: now.filtercolumn, type: now.filtertype, term: now.filterterm },
        sort: now.sortcolumn && { column: now.sortcolumn, method: now.sortmethod, reverse: now.reverse ? 1 : 0 },
        // People count from 0 here, and the APIs from 1.
        page: page && { start: Number(now.start || 0) + 1, size: now.size },
        columns: api.columns && now.columns ? now.columns.split(",").map((c) => c.trim()).filter(Boolean) : [],
      }),
    };
  }

  function shown() {
    const name = chosen.value;
    parts.hidden = !api.functions[name];
    if (parts.hidden) return;
    address.textContent = api.address(name, values());
    data.textContent = JSON.stringify({ function: name, values: values() }, null, 2);
  }

  const answer = area(async () => {
    if (!answered) return [];
    const kinds = Object.entries(VIEWS).map(([id, [title]]) => {
      const one = button(title(), () => {
        view = id;
        // Only the buttons know which view is on, so they stay.
        for (const other of one.parentElement.children) other.setAttribute("aria-pressed", String(other === one));
        body.replaceChildren(VIEWS[id][1](answered.answer));
      });
      one.setAttribute("aria-pressed", String(id === view));
      return one;
    });
    const body = el("div", {}, VIEWS[view][1](answered.answer));
    const good = api.good(answered.answer);
    return section(
      t("apishell.answer"),
      { actions: copyButton(() => JSON.stringify(answered.answer, null, 2), t("apishell.answer")) },
      note(good ? "good" : "bad", good ? t("apishell.well") : t("apishell.failed"), " ", t("apishell.took", { ms: number(answered.ms) })),
      el("div", { class: "row", role: "group", "aria-label": t("apishell.view") }, kinds),
      body,
    );
  });

  const go = el("button", { class: "main" }, t("apishell.run"));
  const run = async (event) => {
    event.preventDefault();
    if (go.getAttribute("aria-disabled")) return;
    go.setAttribute("aria-disabled", "true");
    show(null);
    try {
      const from = performance.now();
      const got = await api.call(chosen.value, values());
      answered = { answer: got, ms: Math.round(performance.now() - from) };
      await answer.reload();
      answer.scrollIntoView({ block: "nearest" });
    } catch (error) {
      if (!(error instanceof SignedOut)) show(error);
    } finally {
      go.removeAttribute("aria-disabled");
    }
  };

  const parts = el("div", { hidden: true },
    el("h3", {}, t("apishell.values")), rows, el("div", { class: "row" }, more),
    settings,
    el("h3", {}, t("apishell.address")), el("p", { class: "hint" }, t("apishell.addresshint")), address,
    el("h3", {}, t("apishell.call")), data);

  const use = (one) => {
    api = one;
    names.replaceChildren(...Object.keys(api.functions).sort().map((name) => el("option", { value: name })));
    hint.textContent = t("apishell.functionhint", { n: number(Object.keys(api.functions).length) });
    columns.hidden = !api.columns;
    choose();
  };
  const which = apis.length > 1 && field({ name: "api", label: t("apishell.api"), kind: "select", options: apis.map((a, i) => [String(i), a.name]) });
  if (which) which.querySelector("select").addEventListener("change", (e) => use(apis[Number(e.target.value)]));
  const form = el("form", { on: { submit: run, input: shown, change: shown } },
    box, which,
    el("div", { class: "field" }, el("label", { for: chosen.id }, t("apishell.function")), chosen, hint, names, documented),
    parts,
    el("div", { class: "row end" }, go));
  use(api);
  return [form, answer];
}
