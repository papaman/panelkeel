import { badge, button, code, el, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { copyButton } from "../kit/form.js";
import { jobs } from "../kit/jobs.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
let repositories, home;

const everything = area(async () => {
  [repositories, { home }] = await Promise.all([uapi("VersionControl/retrieve"), uapi("Variables/get_user_information", { name: "home" })]);
  return section(
    t("customer.repositories.list"),
    { about: t("customer.repositories.listabout"), actions: button(t("customer.repositories.create"), create, { kind: "main" }) },
    table(
      {
        name: t("customer.repositories.list"),
        rows: repositories,
        empty: empty(t("customer.repositories.none")),
        find: t("customer.repositories.find"),
        columns: [
          { name: t("customer.repositories.repository"), value: (r) => `${r.name} ${folder(r)}`, show: nameOf, wide: true },
          { name: t("customer.repositories.state"), value: (r) => r.branch ?? "", show: stateOf, wide: true },
          { name: t("customer.repositories.deployed"), value: (r) => r.last_deployment?.deployment_date ?? 0, show: deployedOf },
        ],
        actions: (r) => [
          r.branch && button(t("customer.repositories.history"), () => location.assign(screenAt("repository-history", { root: folder(r) })), { about: r.name }),
          r.source_repository && button(t("customer.repositories.pull"), () => pull(r), { about: r.name }),
          r.deployable && button(t("customer.repositories.deploy"), () => deploy(r), { about: r.name }),
          button(t("customer.repositories.change"), () => change(r), { about: r.name }),
          button(t("customer.repositories.remove"), () => remove(r), { about: r.name, kind: "danger" }),
        ].filter(Boolean),
      },
      view,
    ),
    el("p", { class: "hint" }, t("customer.repositories.deployhint")),
  );
});

const work = jobs(["create_repository", "update_repository", "deploy"], () => everything.reload());
const reload = async () => {
  await everything.reload();
  await work.reload();
};

const folder = (r) => (r.repository_root.startsWith(`${home}/`) ? r.repository_root.slice(home.length + 1) : r.repository_root);

function nameOf(r) {
  const [address] = r.clone_urls.read_write;
  return [
    el("strong", {}, r.name),
    " ",
    code(folder(r)),
    r.source_repository && el("p", { class: "hint" }, t("customer.repositories.from", { url: r.source_repository.url })),
    address && el("div", { class: "row" }, code(address), copyButton(() => address, t("customer.repositories.address"))),
  ].filter(Boolean);
}

function stateOf(r) {
  if (r.tasks?.length) return badge("info", t("jobs.running"));
  if (!r.branch) return t("customer.repositories.nobranch");
  const last = r.last_update;
  return [code(r.branch), last && el("p", { class: "hint" }, last.message.split("\n")[0], " · ", last.author.replace(/ <.*/, ""), " · ", timeOf(last.date))].filter(Boolean);
}

function deployedOf(r) {
  if (r.last_deployment) return timeOf(r.last_deployment.deployment_date);
  return t(r.deployable ? "customer.repositories.never" : "customer.repositories.notdeployable");
}

function create() {
  ask({
    title: t("customer.repositories.create"),
    fields: [
      { name: "name", label: t("customer.repositories.label"), required: true },
      { name: "repository_root", label: t("customer.repositories.folder"), kind: "code", required: true, hint: t("customer.repositories.folderhint") },
      { name: "url", label: t("customer.repositories.source"), kind: "code", hint: t("customer.repositories.sourcehint") },
    ],
    submit: t("customer.repositories.create"),
    run: async ({ url, ...values }) => {
      const source_repository = url && JSON.stringify({ remote_name: "origin", url });
      await uapi("VersionControl/create", { ...values, type: "git", source_repository });
      say(t("customer.repositories.started"), "info");
      return reload;
    },
  });
}

/** Asking for the branch that is in use fetches what is new in it. */
async function pull(r) {
  try {
    await uapi("VersionControl/update", { repository_root: r.repository_root, branch: r.branch });
    say(t("customer.repositories.started"), "info");
    await reload();
  } catch (error) {
    say(error.message, "bad");
  }
}

async function deploy(r) {
  try {
    await uapi("VersionControlDeployment/create", { repository_root: r.repository_root });
    say(t("customer.repositories.started"), "info");
    await reload();
  } catch (error) {
    say(error.message, "bad");
  }
}

function change(r) {
  ask({
    title: t("customer.repositories.changetitle", { name: r.name }),
    fields: [
      { name: "name", label: t("customer.repositories.label"), required: true, value: r.name },
      r.available_branches.length > 0 && {
        name: "branch",
        label: t("customer.repositories.branch"),
        kind: "select",
        options: r.available_branches,
        value: r.branch,
      },
    ],
    submit: t("customer.repositories.save"),
    run: async ({ name, branch }) => {
      await uapi("VersionControl/update", { repository_root: r.repository_root, name, branch: branch !== r.branch ? branch : undefined });
      say(t("customer.repositories.saved", { name }));
      return reload;
    },
  });
}

function remove(r) {
  ask({
    title: t("customer.repositories.removetitle", { name: r.name }),
    text: t("customer.repositories.removetext", { folder: folder(r) }),
    submit: t("customer.repositories.remove"),
    danger: true,
    run: async () => {
      await uapi("VersionControl/delete", { repository_root: r.repository_root });
      say(t("customer.repositories.removed", { name: r.name }));
      return reload;
    },
  });
}

show(everything, work);
