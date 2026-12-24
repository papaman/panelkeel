// The choice of privileges, for API tokens and for resellers.
import { el, explain, t } from "../kit/dom.js";
import { field } from "../kit/form.js";

const PREFIX = "acl:";

/** The single privileges that a reseller can have. The other one is for an administrator's token. */
export const forResellers = (name) => !["all", "panelkeel-resellers"].includes(name);

/** Fields for these names: first what something here asks for, then the rest. `chosen` are on. */
export function privilegeFields(names, chosen = [], hint = t("server.tokens.scopehint")) {
  const box = (name) =>
    field({ name: PREFIX + name, label: name, kind: "checkbox", value: chosen.includes(name), hint: explain("privileges", name) || undefined });
  const single = names.filter((p) => p !== "all");
  const used = single.filter((p) => explain("privileges", p));
  const rest = single.filter((p) => !explain("privileges", p));
  const everything = chosen.includes("all");
  const boxes = el(
    "div",
    { hidden: everything },
    el("fieldset", {}, el("legend", {}, t("server.tokens.privileges")), el("div", { class: "checks" }, used.map(box))),
    rest.length > 0 && el("details", {}, el("summary", {}, t("server.tokens.others")), el("p", { class: "hint" }, t("server.tokens.othershint")), el("div", { class: "checks" }, rest.map(box))),
  );
  if (!names.includes("all")) return [boxes];
  const scope = field({
    name: "scope",
    label: t("server.tokens.may"),
    kind: "select",
    options: [["some", t("server.tokens.some")], ["all", t("server.tokens.everything")]],
    value: everything ? "all" : "some",
    hint,
  });
  scope.querySelector("select").addEventListener("change", (event) => (boxes.hidden = event.target.value === "all"));
  return [scope, boxes];
}

/** The names that the values of such a form stand for. */
export const chosenPrivileges = (v) =>
  v.scope === "all" ? ["all"] : Object.keys(v).filter((k) => k.startsWith(PREFIX) && v[k]).map((k) => k.slice(PREFIX.length));
