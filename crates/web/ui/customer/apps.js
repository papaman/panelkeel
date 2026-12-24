import { badge, button, code, el, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { jobs, log } from "../kit/jobs.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
/** Rows of `list_applications`, with what `list_apps` knows about each. */
let apps, domains, home, timer;

const states = {
  running: ["good", t("customer.apps.running")],
  starting: ["info", t("customer.apps.starting")],
  failed: ["bad", t("customer.apps.failed")],
  off: ["warn", t("customer.apps.off")],
  unknown: ["warn", t("customer.apps.unknown")],
};
const runtimes = { node: "Node.js", python: "Python" };
const modes = [["production", t("customer.apps.production")], ["development", t("customer.apps.development")]];

const everything = area(async () => {
  const [found, running, names, facts] = await Promise.all([
    uapi("PassengerApps/list_applications"),
    uapi("PanelKeelApps/list_apps"),
    uapi("DomainInfo/list_domains"),
    uapi("Variables/get_user_information", { name: "home" }),
  ]);
  home = facts.home;
  domains = [names.main_domain, ...names.addon_domains, ...names.sub_domains];
  apps = running.map((a) => ({ ...a, ...found[a.name] }));
  // One that starts is soon running or not.
  clearTimeout(timer);
  if (apps.some((a) => a.status === "starting")) timer = setTimeout(() => everything.reload(), 3000);
  return section(
    t("customer.apps.list"),
    { about: t("customer.apps.listabout"), actions: button(t("customer.apps.create"), create, { kind: "main" }) },
    table(
      {
        name: t("customer.apps.list"),
        rows: apps,
        empty: empty(t("customer.apps.none")),
        find: t("customer.apps.find"),
        columns: [
          { name: t("customer.apps.app"), value: (a) => `${a.name} ${folder(a)}`, show: nameOf, wide: true },
          { name: t("customer.apps.address"), value: address, show: (a) => code(address(a)), wide: true },
          { name: t("customer.apps.state"), value: (a) => states[a.status][1], show: stateOf, wide: true },
        ],
        actions: (a) => [
          a.enabled && button(t("customer.apps.restart"), () => restart(a), { about: a.name }),
          button(t("customer.apps.log"), () => log(t("customer.apps.logtitle", { name: a.name }), () => uapi("PanelKeelApps/get_app_log", { name: a.name })), { about: a.name }),
          (a.has_package_json || a.has_requirements_txt) && button(t("customer.apps.packages"), () => packages(a), { about: a.name }),
          button(t("customer.apps.change"), () => change(a), { about: a.name }),
          button(t(a.enabled ? "customer.apps.turnoff" : "customer.apps.turnon"), () => turn(a), { about: a.name }),
          button(t("customer.apps.remove"), () => remove(a), { about: a.name, kind: "danger" }),
        ].filter(Boolean),
      },
      view,
    ),
    el("p", { class: "hint" }, t("customer.apps.files")),
  );
});

const work = jobs(["install_packages"], () => everything.reload());

const folder = (a) => (a.path.startsWith(`${home}/`) ? a.path.slice(home.length + 1) : a.path);
const address = (a) => a.domain + (a.base_uri === "/" ? "" : a.base_uri);
const nameOf = (a) => [el("strong", {}, a.name), " ", code(folder(a)), runtimes[a.runtime] && el("p", { class: "hint" }, runtimes[a.runtime])].filter(Boolean);
const stateOf = (a) => [badge(...states[a.status]), a.problem && el("p", { class: "hint" }, a.problem)].filter(Boolean);

/** Lines of NAME=value, as people keep them in files. */
function variables(text) {
  const names = [];
  const values = [];
  for (const line of text.split("\n").map((l) => l.trim()).filter(Boolean)) {
    const at = line.indexOf("=");
    if (at < 1) throw new Error(t("customer.apps.badline", { line }));
    names.push(line.slice(0, at).trim());
    values.push(line.slice(at + 1));
  }
  return { envvar_name: names, envvar_value: values };
}

const fields = (a = {}) => [
  { name: "name", label: t("customer.apps.label"), required: true, value: a.name },
  { name: "path", label: t("customer.apps.folder"), kind: "code", required: true, value: a.path && folder(a), hint: t("customer.apps.folderhint") },
  { name: "domain", label: t("customer.apps.domain"), kind: "select", options: domains, value: a.domain, required: true },
  !a.name && { name: "base_uri", label: t("customer.apps.uri"), kind: "code", required: true, value: "/", hint: t("customer.apps.urihint") },
  { name: "deployment_mode", label: t("customer.apps.mode"), kind: "select", options: modes, value: a.deployment_mode },
  {
    name: "variables",
    label: t("customer.apps.variables"),
    kind: "textarea",
    rows: 5,
    value: Object.entries(a.envvars ?? {}).map(([n, v]) => `${n}=${v}`).join("\n"),
    hint: t("customer.apps.variableshint"),
  },
];

function create() {
  ask({
    title: t("customer.apps.create"),
    fields: fields(),
    submit: t("customer.apps.create"),
    run: async ({ variables: text, ...values }) => {
      await uapi("PassengerApps/register_application", { ...values, ...variables(text) });
      say(t("customer.apps.created", { name: values.name }));
      return everything.reload;
    },
  });
}

function change(a) {
  ask({
    title: t("customer.apps.changetitle", { name: a.name }),
    fields: fields(a),
    submit: t("customer.apps.save"),
    run: async ({ variables: text, name, ...values }) => {
      const new_name = name !== a.name ? name : undefined;
      await uapi("PassengerApps/edit_application", { name: a.name, new_name, ...values, clear_envvars: 1, ...variables(text) });
      say(t("customer.apps.saved", { name }));
      return everything.reload;
    },
  });
}

async function act(call, params, text, after = everything.reload) {
  try {
    await uapi(call, params);
    say(text);
    await after();
  } catch (error) {
    say(error.message, "bad");
  }
}

const restart = (a) => act("PanelKeelApps/restart_app", { name: a.name }, t("customer.apps.restarted", { name: a.name }));
const turn = (a) =>
  act(
    `PassengerApps/${a.enabled ? "disable" : "enable"}_application`,
    { name: a.name },
    t(a.enabled ? "customer.apps.turnedoff" : "customer.apps.turnedon", { name: a.name }),
  );

function packages(a) {
  const kinds = [a.has_package_json && ["npm", t("customer.apps.npm")], a.has_requirements_txt && ["pip", t("customer.apps.pip")]].filter(Boolean);
  ask({
    title: t("customer.apps.packagestitle", { name: a.name }),
    text: t("customer.apps.packagestext"),
    fields: [{ name: "type", label: t("customer.apps.packagesfrom"), kind: "select", options: kinds }],
    submit: t("customer.apps.packages"),
    run: async ({ type }) => {
      await uapi("PassengerApps/ensure_deps", { app_path: a.path, type });
      say(t("customer.apps.packagesstarted"), "info");
      return work.reload;
    },
  });
}

function remove(a) {
  ask({
    title: t("customer.apps.removetitle", { name: a.name }),
    text: t("customer.apps.removetext", { folder: folder(a) }),
    submit: t("customer.apps.remove"),
    danger: true,
    run: async () => {
      await uapi("PassengerApps/unregister_application", { name: a.name });
      say(t("customer.apps.removed", { name: a.name }));
      return everything.reload;
    },
  });
}

show(everything, work);
