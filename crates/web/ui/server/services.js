import { badge, button, el, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();

function state(s) {
  if (!s.enabled) return badge("info", t("server.services.off"));
  if (!s.running) return badge("bad", t("server.services.stopped"));
  // The reason comes from the last check, which can be some minutes old.
  if (s.problem) return el("div", {}, badge("warn", t("server.services.silent")), " ", s.problem);
  return badge("good", t("server.services.works"));
}

const list = area(async () => {
  const all = (await whm("panelkeel_services")).data.service.filter((s) => s.installed);
  return table(
    {
      name: t("server.services.name"),
      rows: all,
      empty: t("server.services.none"),
      find: t("server.services.find"),
      columns: [
        { name: t("server.services.service"), value: (s) => `${s.display_name} ${s.name}`, show: (s) => [s.display_name, " ", el("code", {}, s.name)] },
        { name: t("server.services.state"), value: (s) => (s.running ? "1" : "0") + (s.problem ?? ""), show: state, wide: true },
        { name: t("server.services.watched"), value: (s) => t(s.monitored ? "kit.yes" : "kit.no") },
      ],
      actions: (s) => [
        s.enabled === 1 && button(t("server.services.restart"), () => restart(s), { about: s.display_name }),
        !s.fixed && button(t("server.services.change"), () => change(s), { about: s.display_name }),
      ],
    },
    view,
  );
});

function restart(s) {
  ask({
    title: t("server.services.restarttitle", { name: s.display_name }),
    text: [t("server.services.restarttext"), s.shares_with.length > 0 && t("server.services.shared", { names: s.shares_with.join(", ") })],
    submit: t("server.services.restart"),
    run: async () => {
      await whm("restartservice", { service: s.name });
      say(t(s.name === "cpsrvd" ? "server.services.restartsoon" : "server.services.restarted", { name: s.display_name }));
      // The panel itself is gone for a moment, so the list waits for it.
      return s.name === "cpsrvd" ? () => setTimeout(() => location.assign(screenAt("services")), 4000) : list.reload;
    },
  });
}

function change(s) {
  const shared = s.shares_with.length > 0;
  ask({
    title: t("server.services.changetitle", { name: s.display_name }),
    text: shared && t("server.services.sharedoff", { names: s.shares_with.join(", ") }),
    fields: [
      !shared && { name: "enabled", label: t("server.services.enabled"), kind: "checkbox", value: Boolean(s.enabled), hint: t("server.services.enabledhint") },
      // What is off is not watched, whatever was chosen for it.
      s.enabled === 1 && { name: "monitored", label: t("server.services.watch"), kind: "checkbox", value: Boolean(s.monitored), hint: t("server.services.watchhint") },
    ],
    submit: t("server.services.save"),
    run: async (v) => {
      // Only what changed, so that a service that is switched off and on again is watched as before.
      const changed = Object.entries(v).filter(([name, on]) => Number(on) !== s[name]).map(([name, on]) => [name, Number(on)]);
      if (changed.length > 0) await whm("configureservice", { service: s.name, ...Object.fromEntries(changed) });
      say(t("server.services.saved", { name: s.display_name }));
      return list.reload;
    },
  });
}

show(list);
