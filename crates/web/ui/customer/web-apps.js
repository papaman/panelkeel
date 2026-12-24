import { badge, button, code, el, link, note, t, timeOf } from "../kit/dom.js";
import { api2, screenAt, uapi, uapiWithNotes, upload } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { jobs } from "../kit/jobs.js";
import { area, empty, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
let timer;

const states = {
  created: ["info", t("customer.web-apps.created")],
  deploying: ["info", t("customer.web-apps.deploying")],
  running: ["good", t("customer.web-apps.running")],
  stopped: ["warn", t("customer.web-apps.stopped")],
  errored: ["bad", t("customer.web-apps.errored")],
};

const everything = area(async () => {
  const [apps, have] = await Promise.all([uapi("WebApp/list"), uapi("WebApp/get_available")]);
  clearTimeout(timer);
  if (apps.some((a) => a.status === "deploying")) timer = setTimeout(() => everything.reload(), 3000);
  if (!have.runtimes.nodejs) return note("info", t("customer.web-apps.nonode"));
  const { limit, used } = have.account.apps;
  return section(
    t("customer.web-apps.list"),
    {
      about: t("customer.web-apps.listabout", { limit, used }),
      actions: [
        button(t("customer.web-apps.fromgit"), fromGit, { kind: "main" }),
        button(t("customer.web-apps.fromfile"), fromFile),
      ],
    },
    table(
      {
        name: t("customer.web-apps.list"),
        rows: apps,
        empty: empty(t("customer.web-apps.none")),
        find: t("customer.web-apps.find"),
        columns: [
          { name: t("customer.web-apps.app"), value: (a) => a.name, show: nameOf, wide: true },
          { name: t("customer.web-apps.address"), value: (a) => a.domain, show: (a) => (a.deployed ? link(a.domain, a.url) : code(a.domain)), wide: true },
          { name: t("customer.web-apps.state"), value: (a) => states[a.status][1], show: stateOf, wide: true },
          { name: t("customer.web-apps.last"), value: (a) => a.last_deploy?.timestamp ?? "", show: (a) => (a.last_deploy ? timeOf(a.last_deploy.timestamp) : t("customer.web-apps.never")) },
        ],
      },
      view,
    ),
  );
});

const nameOf = (a) => [
  link(a.name, screenAt("web-app", { name: a.name })),
  el("p", { class: "hint" }, a.source.url ?? t("customer.web-apps.archive")),
];
const stateOf = (a) => [
  badge(...states[a.status]),
  a.last_deploy?.error_detail && el("p", { class: "hint" }, a.last_deploy.error_detail),
].filter(Boolean);

const name = { name: "name", label: t("customer.web-apps.label"), kind: "code", required: true, pattern: "[a-z0-9]([a-z0-9\\-]*[a-z0-9])?", most: 40, hint: t("customer.web-apps.labelhint") };
const appdir = { name: "appdir", label: t("customer.web-apps.appdir"), kind: "code", hint: t("customer.web-apps.appdirhint") };

/** Goes on where the application is set up and deployed. */
async function stage(params) {
  const { data } = await uapiWithNotes("WebApp/stage", params);
  return () => location.assign(screenAt("web-app", { name: data.name }));
}

function fromGit() {
  ask({
    title: t("customer.web-apps.fromgit"),
    text: t("customer.web-apps.trust"),
    fields: [
      name,
      { name: "source", label: t("customer.web-apps.url"), kind: "code", required: true, hint: t("customer.web-apps.urlhint") },
      { name: "branch", label: t("customer.web-apps.branch"), kind: "code", hint: t("customer.web-apps.branchhint") },
      appdir,
      { name: "ssh_key_name", label: t("customer.web-apps.key"), kind: "code", hint: t("customer.web-apps.keyhint") },
      { name: "sshkeypass", label: t("customer.web-apps.passphrase"), kind: "password", hint: t("customer.web-apps.passphrasehint") },
    ],
    submit: t("customer.web-apps.add"),
    run: (values) => stage({ ...values, source_type: "git" }),
  });
}

function fromFile() {
  ask({
    title: t("customer.web-apps.fromfile"),
    text: t("customer.web-apps.trust"),
    fields: [
      name,
      { name: "file", label: t("customer.web-apps.file"), kind: "file", required: true, hint: t("customer.web-apps.filehint") },
      appdir,
    ],
    submit: t("customer.web-apps.add"),
    run: async ({ file: [file], ...values }) => {
      const { home } = await uapi("Variables/get_user_information", { name: "home" });
      // A name that nothing else has. The kind is found from the content.
      const kept = `web-app-${Date.now()}`;
      const [sent] = await upload(home, [new File([file], kept)]);
      if (sent.status !== 1) throw new Error(sent.reason);
      try {
        return await stage({ ...values, source: kept, source_type: "zip" });
      } finally {
        await api2("Fileman", "fileop", { op: "unlink", sourcefiles: `${home}/${kept}` }).catch(() => {});
      }
    },
  });
}

show(everything, jobs(["web_app"], () => everything.reload()));
