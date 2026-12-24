import { badge, button, code, el, facts, link, note, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi, uapiWithNotes } from "../kit/api.js";
import { ask, askTyped, show as open } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { jobs, log } from "../kit/jobs.js";
import { area, query, say, section, show } from "../kit/screen.js";

const name = query("name");
let app, have, timer;

const states = {
  created: ["info", t("customer.web-apps.created")],
  deploying: ["info", t("customer.web-apps.deploying")],
  running: ["good", t("customer.web-apps.running")],
  stopped: ["warn", t("customer.web-apps.stopped")],
  errored: ["bad", t("customer.web-apps.errored")],
};
const health = {
  healthy: ["good", t("customer.web-app.healthy")],
  stopped: ["warn", t("customer.web-app.stopped")],
  pending: ["info", t("customer.web-app.pending")],
  recovering: ["warn", t("customer.web-app.recovering")],
  needs_attention: ["bad", t("customer.web-app.needsattention")],
  unreachable: ["bad", t("customer.web-app.unreachable")],
  unknown: ["info", t("customer.web-app.unknown")],
};
const causes = {
  healthy: t("customer.web-app.causehealthy"),
  stopped_by_user: t("customer.web-app.causestopped"),
  deploying: t("customer.web-app.causedeploying"),
  never_deployed: t("customer.web-app.causenever"),
  out_of_memory: t("customer.web-app.causememory"),
  crash_on_boot: t("customer.web-app.causeboot"),
  dead: t("customer.web-app.causedead"),
  wedged: t("customer.web-app.causewedged"),
  missing_include: t("customer.web-app.causedomain"),
  public_unreachable: t("customer.web-app.causepublic"),
  app_error: t("customer.web-app.causeerror"),
  unknown: t("customer.web-app.causeunknown"),
};

/** Runs a function for this application, and says what happened with what the server adds. */
async function act(call, params, text) {
  try {
    const { data, notes } = await uapiWithNotes(`WebApp/${call}`, { name, ...params });
    say([text, ...notes].join(" "), notes.length ? "info" : "good");
    await everything.reload();
    return data;
  } catch (error) {
    say(error.message, "bad");
  }
}

const everything = area(async () => {
  const [all, available] = await Promise.all([uapi("WebApp/list"), uapi("WebApp/get_available")]);
  app = all.find((a) => a.name === name);
  have = available.runtimes.nodejs ?? { tags: {} };
  if (!app) return note("bad", t("customer.web-app.gone"));
  clearTimeout(timer);
  if (app.status === "deploying") timer = setTimeout(() => everything.reload(), 3000);
  return [overview(), settings(), variables(), database(), removal()];
});

function overview() {
  const git = app.source.type === "git";
  const program = app.category === "server" && app.deployed;
  const busy = app.status === "deploying";
  const last = app.last_deploy;
  return section(
    app.name,
    {
      actions: busy ? undefined : [
        button(t(app.deployed ? "customer.web-app.again" : "customer.web-app.deploy"), deploy, { kind: "main" }),
        git && button(t("customer.web-app.fetch"), () => redeploy()),
        program && app.status !== "stopped" && button(t("customer.web-app.restart"), () => act("restart", {}, t("customer.web-app.restarted"))),
        program && (app.status === "stopped"
          ? button(t("customer.web-app.start"), () => act("start", {}, t("customer.web-app.started")))
          : button(t("customer.web-app.stop"), () => act("stop", {}, t("customer.web-app.stoppednow")))),
      ].filter(Boolean),
    },
    !app.deployed && !busy && note("info", t("customer.web-app.first")),
    last?.result === "failed" && note("bad", el("p", {}, t("customer.web-app.lastfailed"), " ", last.error_detail ?? "")),
    facts([
      [t("customer.web-apps.state"), badge(...states[app.status])],
      [t("customer.web-apps.address"), app.deployed ? link(app.url, app.url) : code(app.url)],
      [t("customer.web-app.source"), git ? [code(app.source.url), " ", code(app.source.branch)] : t("customer.web-apps.archive")],
      [t("customer.web-app.framework"), app.framework ?? t("customer.web-app.notfound")],
      app.runtime_range && [t("customer.web-app.wants"), code(app.runtime_range)],
      last && [t("customer.web-apps.last"), timeOf(last.timestamp)],
      app.health && [t("customer.web-app.health"), [badge(...health[app.health.state]), " ", causes[app.health.cause] ?? "", " ", timeOf(app.health.checked_at)]],
    ]),
    el("div", { class: "row" },
      program && button(t("customer.web-app.log"), () => logOf("app", t("customer.web-app.log"))),
      last && button(t("customer.web-app.buildlog"), () => logOf("build", t("customer.web-app.buildlog"))),
      app.deployed && button(t("customer.web-app.check"), check)),
  );
}

const logOf = (log_type, title) => log(title, async () => ({ text: (await uapi("WebApp/fetch_logs", { name, log_type, lines: 500 })).lines.join("\n") }));
const started = async () => {
  await everything.reload();
  await work.reload();
};

async function deploy() {
  await act("deploy", {}, t("customer.web-app.deploystarted"));
  await work.reload();
}

async function redeploy(sshkeypass) {
  const run = async (pass) => {
    const { notes } = await uapiWithNotes("WebApp/redeploy", { name, sshkeypass: pass });
    say([t("customer.web-app.deploystarted"), ...notes].join(" "));
    return started;
  };
  try {
    await (await run(sshkeypass))();
  } catch (error) {
    if (error.category !== "source_passphrase_required") return say(error.message, "bad");
    ask({
      title: t("customer.web-app.fetch"),
      text: error.message,
      fields: [{ name: "pass", label: t("customer.web-apps.passphrase"), kind: "password", required: true, hint: t("customer.web-apps.passphrasehint") }],
      submit: t("customer.web-app.fetch"),
      run: ({ pass }) => run(pass),
    });
  }
}

function check() {
  const content = area(async () => {
    const d = await uapi("WebApp/diagnose", { name });
    const seen = d.evidence.public;
    return facts([
      [t("customer.web-app.health"), [badge(...health[d.state]), " ", causes[d.cause] ?? ""]],
      d.evidence.unit && [t("customer.web-app.ended"), String(d.evidence.unit.restarts)],
      d.evidence.loopback !== null && [t("customer.web-app.listens"), t(d.evidence.loopback ? "customer.web-app.yes" : "customer.web-app.no")],
      seen && [t("customer.web-app.visitors"), seen.status ? t("customer.web-app.code", { code: seen.status }) : seen.error ?? ""],
    ]);
  });
  open({ title: t("customer.web-app.check"), content });
}

function settings() {
  const tags = Object.keys(have.tags).reverse();
  // One that the server no longer offers stays with the applications that have it.
  if (!tags.includes(app.runtime_tag)) tags.push(app.runtime_tag);
  const managers = have.tags[app.runtime_tag] ?? [app.package_manager];
  if (!managers.includes(app.package_manager)) managers.push(app.package_manager);
  return section(
    t("customer.web-app.settings"),
    { about: t("customer.web-app.settingsabout") },
    form({
      fields: [
        { name: "domain", label: t("customer.web-app.domain"), kind: "code", required: true, value: app.domain, hint: t("customer.web-app.domainhint") },
        { name: "use_existing_domain", label: t("customer.web-app.takeover"), kind: "checkbox", value: app.use_existing_domain === 1, hint: t("customer.web-app.takeoverhint") },
        { name: "runtime_tag", label: t("customer.web-app.version"), kind: "select", options: tags, value: app.runtime_tag },
        { name: "package_manager", label: t("customer.web-app.manager"), kind: "select", options: managers, value: app.package_manager },
        { name: "build_command", label: t("customer.web-app.build"), kind: "code", value: app.build_command, hint: t("customer.web-app.buildhint") },
        { name: "startup_command", label: t("customer.web-app.command"), kind: "code", value: app.startup_command, hint: t("customer.web-app.commandhint") },
        { name: "output_dir", label: t("customer.web-app.output"), kind: "code", hint: t("customer.web-app.outputhint") },
        app.mode && { name: "mode", label: t("customer.web-app.mode"), kind: "select", options: [["production", t("customer.web-app.production")], ["development", t("customer.web-app.development")]], value: app.mode },
        {
          name: "auto_recovery",
          label: t("customer.web-app.recovery"),
          kind: "select",
          options: [["", t("customer.web-app.recoveryserver")], ["1", t("customer.web-app.recoveryon")], ["0", t("customer.web-app.recoveryoff")]],
          value: String(app.auto_recovery ?? ""),
        },
      ],
      submit: t("customer.web-app.save"),
      run: (values) => configure(changed(values)),
    }),
  );
}

/** Only what somebody changed, so that suggestions stay suggestions. */
function changed({ use_existing_domain: sure, output_dir, ...values }) {
  const now = { ...app, auto_recovery: String(app.auto_recovery ?? "") };
  const out = Object.fromEntries(Object.entries(values).filter(([key, value]) => value !== (now[key] ?? "")));
  // The answer does not say which one is in use.
  if (output_dir) out.output_dir = output_dir;
  if (out.domain || sure !== (app.use_existing_domain === 1)) {
    out.domain ??= app.domain;
    out.use_existing_domain = sure ? 1 : 0;
  }
  return out;
}

async function configure(params) {
  // An empty value goes back to what fits the source.
  const { notes } = await uapiWithNotes("WebApp/configure", { name, ...params }, { empty: true });
  say([t("customer.web-app.saved"), ...notes].join(" "), notes.length ? "info" : "good");
  await everything.reload();
}

function variables() {
  const text = Object.entries(app.env).map(([n, v]) => `${n}=${v}`).join("\n");
  return section(
    t("customer.web-app.variables"),
    { about: t("customer.web-app.variablesabout") },
    !app.env_editable && note("info", t(app.env_status === "tracked" ? "customer.web-app.tracked" : "customer.web-app.notignored")),
    app.env_editable && form({
      fields: [{ name: "env_text", label: t("customer.web-app.variables"), kind: "textarea", rows: 6, value: text, hint: t("customer.web-app.variableshint") }],
      submit: t("customer.web-app.save"),
      run: configure,
    }),
  );
}

function database() {
  const db = app.db;
  const engines = [["mysql", "MySQL"], ["postgresql", "PostgreSQL"]];
  return section(
    t("customer.web-app.database"),
    {
      about: t("customer.web-app.databaseabout"),
      actions: db
        ? button(t(db.origin === "create" ? "customer.web-app.dropdatabase" : "customer.web-app.unlink"), detach, { kind: "danger" })
        : [button(t("customer.web-app.newdatabase"), attach), button(t("customer.web-app.linkdatabase"), attachOld)],
    },
    db && facts([
      [t("customer.web-app.database"), [code(db.name), " ", engines.find(([e]) => e === db.engine)[1]]],
      [t("customer.web-app.given"), db.env_keys.flatMap((k) => [code(k), " "])],
    ]),
  );

  function attach() {
    ask({
      title: t("customer.web-app.newdatabase"),
      fields: [{ name: "db_engine", label: t("customer.web-app.engine"), kind: "select", options: engines }],
      submit: t("customer.web-app.newdatabase"),
      run: (values) => configure({ db: "create", ...values }),
    });
  }
  function attachOld() {
    ask({
      title: t("customer.web-app.linkdatabase"),
      text: t("customer.web-app.linktext"),
      fields: [
        { name: "db_engine", label: t("customer.web-app.engine"), kind: "select", options: engines },
        { name: "db_name", label: t("customer.web-app.database"), kind: "code", required: true },
      ],
      submit: t("customer.web-app.linkdatabase"),
      run: (values) => configure({ db: "link", ...values }),
    });
  }
  function detach() {
    if (db.origin === "create") {
      askTyped({ word: db.name, title: t("customer.web-app.dropdatabase"), text: t("customer.web-app.droptext"), submit: t("customer.web-app.dropdatabase"), run: () => configure({ db: "remove" }) });
    } else {
      ask({ title: t("customer.web-app.unlink"), text: t("customer.web-app.unlinktext"), submit: t("customer.web-app.unlink"), danger: true, run: () => configure({ db: "remove" }) });
    }
  }
}

function removal() {
  const made = app.db?.origin === "create";
  const remove = () =>
    ask({
      title: t("customer.web-app.removetitle", { name }),
      text: t("customer.web-app.removetext", { folder: `.webapps/${name}.bak` }),
      fields: [made && { name: "delete_database", label: t("customer.web-app.removedatabase", { name: app.db.name }), kind: "checkbox" }],
      submit: t("customer.web-app.remove"),
      danger: true,
      run: async ({ delete_database }) => {
        await uapi("WebApp/delete", { name, verify: 1, delete_database: made ? Number(delete_database) : undefined });
        return () => location.assign(screenAt("web-apps"));
      },
    });
  return section(t("customer.web-app.remove"), {
    about: t("customer.web-app.removeabout"),
    actions: button(t("customer.web-app.remove"), remove, { kind: "danger" }),
  });
}

const work = jobs(["web_app"], () => everything.reload());
show(el("p", { class: "back" }, link(t("customer.web-app.back"), screenAt("web-apps"))), everything, work);
