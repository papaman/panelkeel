import { badge, button, code, number, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const words = ["domain", "ip", "ipv6", "serial", "nameserver", "rpemail"].map((w) => `%${w}%`).join(", ");
const text = (value) => ({ name: "text", label: t("server.zone-templates.text"), kind: "textarea", rows: 16, required: true, value, hint: t("server.zone-templates.texthint", { words }) });

const everything = area(async () => {
  const { templates } = (await whm("panelkeel_dns_templates")).data;
  const start = templates.find((x) => x.name === "standard")?.text ?? "";
  return table(
    {
      name: t("server.zone-templates.name"),
      rows: templates,
      empty: "",
      create: button(t("server.zone-templates.create"), () => create(start), { kind: "main" }),
      columns: [
        { name: t("server.zone-templates.template"), value: (x) => x.name, show: (x) => code(x.name) },
        {
          name: t("server.zone-templates.origin"),
          value: origin,
          show: (x) => (x.built_in && !x.changed ? origin(x) : badge("info", origin(x))),
        },
        { name: t("server.zone-templates.zones"), value: (x) => x.zones, show: (x) => number(x.zones), number: true },
      ],
      actions: (x) => [
        button(t("server.zone-templates.edit"), () => edit(x), { about: x.name }),
        x.built_in
          ? Boolean(x.changed) && button(t("server.zone-templates.undo"), () => remove(x), { about: x.name })
          : button(t("server.zone-templates.remove"), () => remove(x), { about: x.name, kind: "danger" }),
      ],
    },
    view,
  );
});

const origin = (x) => t(!x.built_in ? "server.zone-templates.own" : x.changed ? "server.zone-templates.changed" : "server.zone-templates.standard");
const save = async (name, v) => {
  say((await whm("panelkeel_save_dns_template", { name, text: `${v.text}\n` })).reason);
  return everything.reload;
};

function create(start) {
  ask({
    title: t("server.zone-templates.create"),
    fields: [{ name: "name", label: t("server.zone-templates.template"), kind: "code", required: true, hint: t("server.zone-templates.namehint") }, text(start)],
    submit: t("server.zone-templates.create"),
    run: (v) => save(v.name, v),
  });
}

function edit(x) {
  ask({
    title: t("server.zone-templates.edittitle", { name: x.name }),
    text: t("server.zone-templates.editabout"),
    fields: [text(x.text)],
    submit: t("server.zone-templates.save"),
    run: (v) => save(x.name, v),
  });
}

function remove(x) {
  ask({
    title: t(x.built_in ? "server.zone-templates.undotitle" : "server.zone-templates.removetitle", { name: x.name }),
    text: t(x.built_in ? "server.zone-templates.undotext" : "server.zone-templates.removetext"),
    submit: t(x.built_in ? "server.zone-templates.undo" : "server.zone-templates.remove"),
    danger: true,
    run: async () => {
      say((await whm("panelkeel_remove_dns_template", { name: x.name })).reason);
      return everything.reload;
    },
  });
}

show(everything);
