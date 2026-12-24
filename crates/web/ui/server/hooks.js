import { badge, button, code, el, number, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const list = area(async () => {
  const { categories } = (await whm("list_hooks")).data;
  const rows = categories.flatMap((c) =>
    c.events.flatMap((e) => e.stages.flatMap((s) => s.actions.map((a) => ({ ...a, event: `${c.category}::${e.event}`, stage: s.stage })))),
  );
  const when = (h) => ({ pre: t("server.hooks.pre"), post: t("server.hooks.post") })[h.stage] ?? h.stage;
  // Hooks of functions run as the account, unless they ask for more.
  const rights = (h) => t(h.event.startsWith("Cpanel::") && !h.escalateprivs ? "server.hooks.account" : "server.hooks.root");
  const state = (h) => t(h.enabled ? "server.hooks.on" : "server.hooks.off");
  return table(
    {
      name: t("server.hooks.name"),
      rows,
      empty: empty(t("server.hooks.none")),
      find: t("server.hooks.find"),
      columns: [
        { name: t("server.hooks.event"), value: (h) => h.event, show: (h) => h.event.split("::").flatMap((part, i) => (i ? ["::", el("wbr"), part] : [part])) },
        {
          name: t("server.hooks.stage"),
          value: when,
          show: (h) => (h.blocking && h.stage === "pre" ? [when(h), " ", badge("info", t("server.hooks.blocking"))] : when(h)),
        },
        {
          name: t("server.hooks.program"),
          value: (h) => `${h.hook} ${h.notes}`,
          show: (h) => [code(h.hook), h.notes && el("p", { class: "hint" }, h.notes)],
          wide: true,
        },
        { name: t("server.hooks.rights"), value: rights },
        { name: t("server.hooks.weight"), value: (h) => h.weight, show: (h) => number(h.weight), number: true },
        { name: t("server.hooks.state"), value: state, show: (h) => badge(h.enabled ? "good" : "", state(h)) },
      ],
      actions: (h) => [
        button(t("server.hooks.edit"), () => edit(h), { about: h.hook }),
        button(t("server.hooks.delete"), () => remove(h), { about: h.hook, kind: "danger" }),
      ],
    },
    view,
  );
});

function edit(h) {
  ask({
    title: t("server.hooks.edittitle"),
    text: el("p", {}, code(h.hook)),
    fields: [
      { name: "enabled", label: t("server.hooks.enabled"), kind: "checkbox", value: Boolean(h.enabled) },
      { name: "weight", label: t("server.hooks.weightfield"), kind: "number", min: 0, value: String(h.weight), required: true, hint: t("server.hooks.weighthint") },
      { name: "notes", label: t("server.hooks.notes"), value: h.notes, most: 2000 },
    ],
    submit: t("server.hooks.save"),
    run: async (v) => {
      await whm("edit_hook", { id: h.id, enabled: v.enabled ? 1 : 0, weight: v.weight, notes: v.notes });
      say(t("server.hooks.saved"));
      return list.reload;
    },
  });
}

function remove(h) {
  ask({
    title: t("server.hooks.deletetitle"),
    text: [el("p", {}, code(h.hook)), t("server.hooks.deletetext")],
    submit: t("server.hooks.delete"),
    danger: true,
    run: async () => {
      await whm("delete_hook", { id: h.id });
      say(t("server.hooks.deleted"));
      return list.reload;
    },
  });
}

show(list);
