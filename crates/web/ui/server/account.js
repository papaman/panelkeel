import { badge, button, code, dateOf, el, facts, limit, link, may, megabytes, note, t, timeOf } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ownFeatures } from "../shared/features.js";
import { ask, askTyped } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { scale } from "../kit/gauge.js";
import { area, query, say, section, show } from "../kit/screen.js";
import { openPanel } from "../shared/open-panel.js";
import { shellOptions } from "../shared/shells.js";

const user = query("user");
const back = el("p", { class: "back" }, link(t("server.account.back"), screenAt("accounts")));

const account = area(async () => {
  if (!user) throw new Error(t("server.account.missing"));
  const [found, packages, resellers] = await Promise.all([
    whm("accountsummary", { user }),
    may("upgrade-account") && may("list-pkgs") && whm("listpkgs"),
    may("all") && whm("listresellers"),
  ]);
  const a = found.data.acct[0];
  const used = parseFloat(a.diskused) || 0;
  const mb = (value) => limit(value === "unlimited" ? value : parseFloat(value), megabytes);
  return [
    section(
      a.domain,
      { actions: !a.suspended && may("create-user-session") && button(t("server.account.open"), () => openPanel(user), { kind: "main" }) },
      Boolean(a.suspended) &&
        note(
          "warn",
          el("p", {}, t("server.account.issuspended"), " ", timeOf(Number(a.suspendtime))),
          el("p", {}, t("server.account.reason"), " ", el("q", {}, a.suspendreason)),
          may("suspend-acct") && button(t("server.account.unsuspend"), unsuspend),
        ),
      facts([
        [t("frame.user"), code(a.user)],
        [t("server.accounts.state"), a.suspended ? badge("bad", t("server.accounts.suspended")) : badge("good", t("server.accounts.active"))],
        [t("server.accounts.package"), a.plan],
        resellers && [t("server.accounts.owner"), code(a.owner)],
        [
          t("server.accounts.disk"),
          [t("customer.home.of", { used: megabytes(used), most: mb(a.disklimit) }), a.disklimit !== "unlimited" && scale(used, parseFloat(a.disklimit))],
        ],
        [t("server.account.files"), limit(a.inodesused)],
        [t("server.packages.databases"), limit(a.maxsql)],
        [t("customer.home.ip"), code(a.ip)],
        a.ipv6.length > 0 && [t("server.ipv6.address"), code(a.ipv6[0])],
        [t("customer.home.contact"), a.email || t("server.account.nocontact")],
        [t("server.account.shell"), code(a.shell)],
        [t("server.accounts.created"), dateOf(a.unix_startdate)],
        may("manage-dns-records") && [t("server.account.dns"), link(t("server.account.records"), screenAt("zones", { zone: a.domain }))],
      ]),
    ),
    packages && section(
      t("server.account.package"),
      { about: t("server.account.packageabout") },
      form({
        fields: [{ name: "pkg", label: t("server.accounts.package"), kind: "select", options: packages.data.pkg.map((p) => p.name), value: a.plan }],
        submit: t("server.account.changepackage"),
        run: async ({ pkg }) => {
          await whm("changepackage", { user, pkg });
          say(t("server.account.packagechanged", { user, name: pkg }));
          await account.reload();
        },
      }),
    ),
    // What only an administrator sees: the reseller who looks after the account.
    resellers && resellers.data.reseller.length > 0 && section(
      t("server.account.owner"),
      { about: t("server.account.ownerabout") },
      form({
        fields: [{ name: "owner", label: t("server.accounts.owner"), kind: "select", options: ["root", ...resellers.data.reseller], value: a.owner }],
        submit: t("server.account.changeowner"),
        run: async ({ owner }) => {
          await whm("modifyacct", { user, owner });
          say(t("server.account.ownerchanged", { user, owner }));
          await account.reload();
        },
      }),
    ),
    may("edit-account") && may("create-acct") && section(
      t("server.features.name"),
      { about: t("server.account.featuresabout"), actions: button(t("server.account.features"), () => ownFeatures(user)) },
    ),
    may("edit-account") && section(
      t("server.account.names"),
      { about: t("server.account.namesabout") },
      form({
        fields: [
          { name: "domain", label: t("server.account.domain"), value: a.domain, required: true },
          { name: "newuser", label: t("frame.user"), value: a.user, required: true, hint: t("server.account.userhint") },
          { name: "databases", label: t("server.account.databases"), kind: "checkbox", value: true },
        ],
        submit: t("server.account.changenames"),
        run: async ({ domain, newuser, databases }) => {
          const answer = await whm("modifyacct", { user, domain, newuser, rename_database_objects: databases ? 1 : 0 });
          say(t("server.account.nameschanged"));
          const notes = answer.answer.metadata.output.warnings.flatMap((w) => w.split("\n"));
          const now = answer.data.user;
          show(back, section(
            answer.data.domain,
            {},
            el("ul", {}, notes.map((n) => el("li", {}, n))),
            el("p", {}, link(t("server.account.toaccount"), screenAt("account", { user: now }))),
          ));
        },
      }),
    ),
    may("passwd") && section(
      t("server.account.password"),
      { about: t("server.account.passwordabout") },
      form({
        fields: [{ name: "password", label: t("kit.newpassword"), kind: "newpassword", required: true, least: 5 }],
        submit: t("server.account.changepassword"),
        run: async ({ password }) => {
          await whm("passwd", { user, password });
          say(t("server.account.passwordchanged", { user }));
        },
      }),
    ),
    may("allow-shell") && may("edit-account") && section(
      t("server.account.shell"),
      { about: t("server.account.shellabout") },
      form({
        fields: [{ name: "shell", label: t("server.account.shell"), kind: "select", options: shellOptions(a.shell), value: a.shell }],
        submit: t("server.account.changeshell"),
        run: async ({ shell }) => {
          await whm("modifyacct", { user, shell });
          say(t("server.account.shellchanged", { user }));
          await account.reload();
        },
      }),
    ),
    may("suspend-acct", "kill-acct") && section(
      t("server.account.end"),
      { about: t(a.suspended ? "server.account.endabout2" : "server.account.endabout") },
      el("div", { class: "row" }, !a.suspended && may("suspend-acct") && button(t("server.account.suspend"), suspend), may("kill-acct") && button(t("server.account.remove"), () => remove(a.domain), { kind: "danger" })),
    ),
  ];
});

function suspend() {
  ask({
    title: t("server.account.suspendtitle", { user }),
    text: t("server.account.suspendtext"),
    fields: [{ name: "reason", label: t("server.account.why"), most: 200, hint: t("server.account.whyhint") }],
    submit: t("server.account.suspend"),
    danger: true,
    run: async ({ reason }) => {
      await whm("suspendacct", { user, reason });
      say(t("server.account.nowsuspended", { user }));
      return account.reload;
    },
  });
}

async function unsuspend() {
  try {
    await whm("unsuspendacct", { user });
    say(t("server.account.unsuspended", { user }));
  } catch (error) {
    say(error.message, "bad");
  }
  await account.reload();
}

function remove(domain) {
  askTyped({
    word: user,
    title: t("server.account.removetitle", { user }),
    text: t("server.account.removetext", { domain }),
    submit: t("server.account.remove"),
    run: async () => {
      await whm("removeacct", { username: user });
      const done = section(t("server.account.removed", { user }), { about: t("server.account.removedabout") });
      return () => {
        show(back, done);
        back.querySelector("a").focus();
      };
    },
  });
}

show(back, account);
