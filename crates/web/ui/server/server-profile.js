import { badge, button, el, many, note, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, section, show } from "../kit/screen.js";

const log = el("div", { "aria-live": "polite" });

const profiles = area(async () => {
  const [now, all] = await Promise.all([whm("get_current_profile"), whm("get_available_profiles")]);
  return all.data.profiles.map((p) => one(p, now.data));
});

function one(p, now) {
  const active = p.code === now.code;
  const names = (roles) => roles.map((r) => r.name).join(", ") || t("server.server-profile.nothing");
  const row = (label, roles) => el("div", {}, el("dt", {}, label), el("dd", {}, names(roles)));
  const on = new Set(now.enabled_roles.map((r) => r.module));
  // For the active one, what really runs: a program may not be installed.
  const lists = active
    ? [row(t("server.server-profile.on"), now.enabled_roles), row(t("server.server-profile.off"), now.disabled_roles)]
    : [row(t("server.server-profile.on"), p.enabled_roles), row(t("server.server-profile.choice"), p.optional_roles), row(t("server.server-profile.off"), p.disabled_roles)];
  const change = button(active ? t("server.server-profile.options") : t("server.server-profile.activate"), () => choose(p, active ? on : new Set()), { about: p.name });
  return section(
    p.name,
    { about: p.description, actions: (!active || p.optional_roles.length > 0) && change },
    (active || p.experimental === 1) &&
      el("p", {}, active && badge("good", t("server.server-profile.active")), " ", p.experimental === 1 && badge("warn", t("server.server-profile.experimental"))),
    el("dl", { class: "facts" }, lists),
  );
}

/** The tools for a kind of database come and go with it, so they are no choice of their own. */
const choices = (p) => p.optional_roles.filter((r) => !r.module.endsWith("Client"));

function choose(p, on) {
  ask({
    title: t("server.server-profile.choosetitle", { name: p.name }),
    text: t("server.server-profile.choosetext"),
    fields: choices(p).map((r) => ({ name: r.module, label: r.name, kind: "checkbox", value: on.has(r.module), hint: r.description })),
    submit: t("server.server-profile.next"),
    run: async (v) => {
      const optional = JSON.stringify(Object.fromEntries(Object.entries(v).map(([role, wanted]) => [role, wanted ? 1 : 0])));
      const { losses } = (await whm("panelkeel_profile_losses", { code: p.code, optional })).data;
      return () => confirm(p, optional, losses);
    },
  });
}

function confirm(p, optional, losses) {
  ask({
    title: t("server.server-profile.confirmtitle", { name: p.name }),
    text: [
      losses.length > 0 ? t("server.server-profile.losses") : t("server.server-profile.nolosses"),
      losses.length > 0 && el("ul", {}, losses.map((l) => el("li", {}, `${l.name}: `, many("server.server-profile.accounts", l.accounts)))),
      t("server.server-profile.confirmtext"),
    ],
    submit: t("server.server-profile.activate"),
    danger: losses.length > 0,
    run: async () => {
      const id = (await whm("start_profile_activation", { code: p.code, optional })).data.log_id;
      return () => follow(id);
    },
  });
}

async function follow(id) {
  const lines = el("pre", { tabindex: "0", "aria-label": t("server.server-profile.log") });
  log.replaceChildren(section(t("server.server-profile.log"), {}, lines));
  for (;;) {
    try {
      const now = (await whm("panelkeel_profile_progress", { log_id: id })).data;
      lines.textContent = now.lines.join("\n");
      if (!now.running) {
        if (now.problem) log.append(note("bad", el("p", { role: "alert" }, now.problem)));
        else say(t("server.server-profile.done"));
        return profiles.reload();
      }
    } catch (error) {
      log.append(note("bad", el("p", { role: "alert" }, error.message)));
      return undefined;
    }
    await new Promise((later) => setTimeout(later, 1000));
  }
}

/** What a page that was opened again shows of the last activation. */
async function resume() {
  try {
    const now = (await whm("panelkeel_profile_progress")).data;
    if (now.running) await follow(now.log_id);
  } catch {
    // There was none.
  }
}

show(log, profiles);
resume();
