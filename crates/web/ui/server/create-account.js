import { button, code, el, facts, link, may, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { copyButton, form } from "../kit/form.js";
import { area, section, show } from "../kit/screen.js";
import { openPanel } from "../shared/open-panel.js";
import { suggestion } from "../shared/user-name.js";

const page = area(async () => {
  const [packages, resellers, servers] = await Promise.all([
    may("list-pkgs") ? whm("listpkgs").then((a) => a.data.pkg.map((p) => p.name)) : ["default"],
    may("all") ? whm("listresellers").then((a) => a.data.reseller) : [],
    may("all") ? whm("list_linked_server_nodes").then((a) => a.data.payload.filter((s) => "Mail" in s.worker_capabilities).map((s) => s.alias)) : [],
  ]);
  const made = form({
    fields: [
      { name: "domain", label: t("server.create-account.domain"), kind: "code", required: true, hint: t("server.create-account.domainhint") },
      { name: "username", label: t("server.create-account.user"), kind: "code", required: true, most: 16, pattern: "[a-z][a-z0-9]*", hint: t("server.create-account.userhint") },
      { name: "password", label: t("kit.password"), kind: "newpassword", required: true, least: 5 },
      { name: "contactemail", label: t("server.create-account.email"), kind: "email" },
      { name: "plan", label: t("server.accounts.package"), kind: "select", options: packages, value: "default" },
      resellers.length > 0 && { name: "owner", label: t("server.accounts.owner"), kind: "select", options: ["root", ...resellers], hint: t("server.create-account.ownerhint") },
      servers.length > 0 && {
        name: "mail_node_alias",
        label: t("server.create-account.mail"),
        kind: "select",
        options: [["", t("server.create-account.mailowner")], [".local", t("server.create-account.mailhere")], ...servers.map((name) => [name, name])],
        hint: t("server.create-account.mailhint"),
      },
    ],
    submit: t("server.create-account.go"),
    run: async (v) => {
      const answer = await whm("createacct", { ...v, showpass: 0 });
      done(v, answer);
    },
  });
  // Suggests a name until someone writes their own.
  const { domain, username } = made.elements;
  let own = false;
  username.addEventListener("input", () => (own = username.value !== ""));
  domain.addEventListener("input", () => {
    if (!own) username.value = suggestion(domain.value.trim());
  });
  return made;
});

function done(v, answer) {
  const user = v.username;
  const box = section(
    t("server.create-account.done", { user }),
    { about: t("server.create-account.doneabout") },
    facts([
      [t("server.create-account.domain"), v.domain],
      [t("frame.user"), code(user)],
      [t("kit.password"), el("span", { class: "row" }, code(v.password), copyButton(() => v.password, t("kit.password")))],
    ]),
    el("h3", {}, t("server.create-account.report")),
    el("pre", { tabindex: "0" }, answer.output.trim()),
    el(
      "div",
      { class: "row" },
      may("create-user-session") && button(t("server.account.open"), () => openPanel(user), { kind: "main" }),
      may("acct-summary") && el("a", { class: "button", href: screenAt("account", { user }) }, t("server.create-account.manage")),
      link(t("server.create-account.another"), screenAt("create-account")),
    ),
  );
  box.tabIndex = -1;
  show(box);
  box.focus();
}

show(page);
