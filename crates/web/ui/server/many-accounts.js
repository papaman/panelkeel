import { may, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { choice, forMany } from "../shared/many.js";

const view = memory();
const keep = ["", t("server.many-accounts.keep")];

const list = area(async () => {
  const [accounts, packages, resellers] = await Promise.all([
    whm("listaccts", { want: "user,domain,owner,plan" }),
    may("upgrade-account") && may("list-pkgs") && whm("listpkgs"),
    may("all") && whm("listresellers"),
  ]);
  const all = accounts.data.acct;
  const chosen = choice(all.map((a) => a.user));
  const settings = may("edit-account");
  const yesNo = (name, label, yes, no) => ({ name, label, kind: "select", options: [keep, ["1", yes], ["0", no]] });
  return [
    chosen.tools,
    table({
      name: t("server.accounts.name"),
      rows: all,
      empty: t("server.accounts.none"),
      find: t("server.accounts.find"),
      columns: [
        { name: t("server.accounts.domain"), value: (a) => a.domain, show: (a) => chosen.box(a.user, a.domain) },
        { name: t("server.accounts.user"), value: (a) => a.user },
        { name: t("server.accounts.package"), value: (a) => a.plan },
        { name: t("server.accounts.owner"), value: (a) => a.owner },
      ],
    }, view),
    section(
      t("server.many-accounts.change"),
      { about: t("server.many-accounts.changeabout") },
      form({
        fields: [
          packages && { name: "pkg", label: t("server.accounts.package"), kind: "select", options: [keep, ...packages.data.pkg.map((p) => p.name)], hint: t("server.account.packageabout") },
          resellers && { name: "owner", label: t("server.accounts.owner"), kind: "select", options: [keep, "root", ...resellers.data.reseller] },
          settings && yesNo("backup", t("server.many-accounts.backup"), t("kit.yes"), t("kit.no")),
          settings && yesNo("OUTGOING_EMAIL_SUSPENDED", t("server.many-accounts.mail"), t("server.many-accounts.mailoff"), t("server.many-accounts.mailon")),
          settings && { name: "start", label: t("server.many-accounts.start"), kind: "date", hint: t("server.many-accounts.starthint") },
        ],
        submit: t("server.many-accounts.go"),
        run: async ({ pkg, start, ...others }) => {
          const users = chosen.names();
          const changes = Object.fromEntries(Object.entries(others).filter(([, value]) => value));
          if (start) changes.STARTDATE = Date.parse(start) / 1000;
          if (!pkg && !Object.keys(changes).length) throw new Error(t("server.many-accounts.nothing"));
          await forMany(users, async (user) => {
            if (pkg) await whm("changepackage", { user, pkg });
            if (Object.keys(changes).length) await whm("modifyacct", { user, ...changes });
          });
          await list.reload();
        },
      }),
    ),
  ];
});

show(list);
