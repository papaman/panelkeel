import { badge, button, code, el, facts, may, note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, section, show } from "../kit/screen.js";
import { form } from "../kit/form.js";

const FOLDER = "public_ftp";
const BANNER = ".banner";

const everything = area(async () => {
  const [{ allows }, server, { port }] = await Promise.all([
    uapi("Ftp/allows_anonymous_ftp"),
    uapi("Ftp/get_ftp_daemon_info"),
    uapi("Ftp/get_port"),
  ]);
  return [
    !server.enabled && note("warn", t("customer.ftp-connections.stopped")),
    section(
      t("customer.public-ftp.visitors"),
      {
        about: t("customer.public-ftp.visitorsabout", { folder: FOLDER }),
        actions: allows
          ? button(t("customer.public-ftp.close"), () => set(0), { kind: "danger" })
          : button(t("customer.public-ftp.open"), open, { kind: "main" }),
      },
      el("p", {}, allows ? badge("warn", t("customer.public-ftp.opened")) : badge("info", t("customer.public-ftp.closed"))),
      allows && facts([
        [t("customer.public-ftp.server"), code(location.hostname)],
        [t("customer.public-ftp.port"), code(String(port))],
        [t("customer.public-ftp.login"), code(`anonymous@${main}`)],
        [t("kit.password"), t("customer.public-ftp.any")],
      ]),
      el("p", { class: "hint" }, t("customer.public-ftp.uploads")),
    ),
    allows && may("filemanager") && section(t("customer.public-ftp.welcome"), { about: t("customer.public-ftp.welcomeabout") }, await welcome()),
  ];
});
let main = "";

async function set(on) {
  await uapi("Ftp/set_anonymous_ftp", { set: on });
  say(t(on ? "customer.public-ftp.openeddone" : "customer.public-ftp.closeddone"));
  await everything.reload();
}

function open() {
  ask({
    title: t("customer.public-ftp.opentitle"),
    text: t("customer.public-ftp.opentext", { folder: FOLDER }),
    submit: t("customer.public-ftp.open"),
    run: async () => {
      await uapi("Ftp/set_anonymous_ftp", { set: 1 });
      say(t("customer.public-ftp.openeddone"));
      return everything.reload;
    },
  });
}

async function welcome() {
  const { files } = await uapi("Fileman/list_files", { dir: FOLDER, show_hidden: 1, only_these_files: BANNER });
  const has = files.length > 0;
  const value = has ? (await uapi("Fileman/get_file_content", { dir: FOLDER, file: BANNER })).content : "";
  return form({
    fields: [{ name: "content", label: t("customer.public-ftp.message"), kind: "textarea", rows: 4, value, hint: t("customer.public-ftp.messagehint") }],
    submit: t("customer.public-ftp.save"),
    run: async (v) => {
      await uapi("Fileman/save_file_content", { dir: FOLDER, file: BANNER, content: v.content });
      say(t("customer.public-ftp.saved"));
    },
  });
}

show(area(async () => {
  main = (await uapi("DomainInfo/list_domains")).main_domain;
  return everything;
}));
