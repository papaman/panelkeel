import { badge, button, code, el, facts, limit, link, megabytes, note, number, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask, askTyped } from "../kit/dialog.js";
import { field, form } from "../kit/form.js";
import { area, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { chosenPrivileges, forResellers, privilegeFields } from "../shared/privileges.js";

const user = query("user");
const back = el("p", { class: "back" }, link(t("server.reseller.back"), screenAt("resellers")));
const views = { accounts: memory(), packages: memory() };

const page = area(async () => {
  if (!user) throw new Error(t("server.account.missing"));
  const [found, mine, accounts, packages] = await Promise.all([
    whm("panelkeel_reseller", { user }),
    whm("myprivs"),
    whm("listaccts", { want: "user,domain,owner,plan,suspended" }),
    whm("listpkgs"),
  ]);
  const r = found.data.reseller;
  const own = accounts.data.acct.find((a) => a.user === user);
  const owned = accounts.data.acct.filter((a) => a.owner === user);
  const customers = owned.filter((a) => a.user !== user);
  return [
    section(
      own?.domain ?? user,
      {},
      facts([
        [t("frame.user"), link(user, screenAt("account", { user }))],
        [t("server.accounts.state"), own?.suspended ? badge("bad", t("server.accounts.suspended")) : badge("good", t("server.accounts.active"))],
        [t("server.accounts.name"), t("customer.home.of", { used: number(r.accounts.length), most: limit(r.account_limit) })],
        [t("server.reseller.itself"), t(own?.owner === user ? "kit.yes" : "kit.no")],
      ]),
      table(
        {
          name: t("server.accounts.name"),
          rows: customers,
          empty: t("server.reseller.nocustomers"),
          find: t("server.accounts.find"),
          columns: [
            { name: t("server.accounts.domain"), value: (a) => a.domain, show: (a) => link(a.domain, screenAt("account", { user: a.user })) },
            { name: t("server.accounts.user"), value: (a) => a.user, show: (a) => code(a.user) },
            { name: t("server.accounts.package"), value: (a) => a.plan },
          ],
        },
        views.accounts,
      ),
    ),
    section(
      t("server.tokens.privileges"),
      { about: t("server.reseller.privilegesabout") },
      form({
        fields: privilegeFields(["all", ...Object.keys(mine.data.privileges[0]).filter(forResellers)].sort(), r.privileges, t("server.reseller.everything")),
        submit: t("server.reseller.saveprivileges"),
        run: async (v) => {
          await whm("setacls", { reseller: user, ...Object.fromEntries(chosenPrivileges(v).map((name) => [`acl-${name}`, 1])) });
          say(t("server.reseller.privilegessaved", { user }));
          await page.reload();
        },
      }),
    ),
    section(t("server.reseller.limits"), { about: t("server.reseller.limitsabout") }, limits(r)),
    Boolean(r.package_limits) && section(t("server.packages.name"), { about: t("server.reseller.packagesabout") }, packageList(r, packages.data.pkg)),
    section(
      t("server.name-servers.name"),
      { about: t("server.reseller.namesabout") },
      form({
        fields: [0, 1, 2, 3].map((i) => ({ name: `ns${i}`, label: t("server.name-servers.number", { number: i + 1 }), kind: "code", value: r.name_servers[i] })),
        submit: t("server.name-servers.save"),
        run: async (v) => {
          await whm("setresellernameservers", { user, nameservers: Object.values(v).filter(Boolean).join(",") });
          say(t("server.reseller.namessaved", { user }));
          await page.reload();
        },
      }),
    ),
    section(
      t("server.reseller.end"),
      { about: t("server.reseller.endabout") },
      r.suspended_accounts > 0 && note("info", el("p", {}, t("server.reseller.somesuspended", { count: number(r.suspended_accounts) }))),
      el(
        "div",
        { class: "row" },
        button(t("server.reseller.suspend"), suspend),
        (own?.suspended === 1 || r.suspended_accounts > 0) && button(t("server.reseller.unsuspend"), unsuspend),
        button(t("server.reseller.remove"), remove, { kind: "danger" }),
        customers.length > 0 && button(t("server.reseller.terminate"), () => terminate(customers), { kind: "danger" }),
      ),
    ),
  ];
});

function limits(r) {
  const space = r.resources;
  return form({
    fields: [
      { name: "accounts", label: t("server.reseller.accounts"), kind: "number", min: 0, value: r.account_limit, hint: t("server.reseller.accountshint") },
      { name: "disk", label: `${t("server.packages.limits.disk")} ${t("server.packages.mb")}`, kind: "number", min: 0, value: space?.disk_mb, hint: t("server.reseller.spacehint") },
      { name: "oversell", label: t("server.reseller.oversell"), kind: "checkbox", value: space?.oversell_disk, hint: t("server.reseller.oversellhint") },
      { name: "bandwidth", label: `${t("server.packages.limits.bandwidth")} ${t("server.packages.mb")}`, kind: "number", min: 0, value: space?.bandwidth_mb },
      { name: "bypackage", label: t("server.reseller.bypackage"), kind: "checkbox", value: r.package_limits, hint: t("server.reseller.bypackagehint") },
    ],
    submit: t("server.reseller.savelimits"),
    run: async (v) => {
      if (Boolean(v.disk) !== Boolean(v.bandwidth)) throw new Error(t("server.reseller.both"));
      await whm("setresellerlimits", {
        user,
        enable_account_limit: v.accounts ? 1 : 0,
        account_limit: v.accounts,
        enable_resource_limits: v.disk ? 1 : 0,
        diskspace_limit: v.disk,
        bandwidth_limit: v.bandwidth,
        enable_overselling: v.oversell || space?.oversell_bandwidth ? 1 : 0,
        enable_overselling_diskspace: v.oversell ? 1 : 0,
        enable_overselling_bandwidth: space?.oversell_bandwidth ? 1 : 0,
        enable_package_limits: v.bypackage ? 1 : 0,
        enable_package_limit_numbers: v.bypackage ? 1 : 0,
      });
      say(t("server.reseller.limitssaved", { user }));
      await page.reload();
    },
  });
}

function packageList(r, all) {
  const own = (name) => name.startsWith(`${user}_`);
  const rule = (p) => r.packages[p.name] ?? { allowed: own(p.name) ? 1 : 0, number: null };
  // Packages of other resellers are none of this one's business.
  return table(
    {
      name: t("server.packages.name"),
      rows: all.filter((p) => own(p.name) || !p.name.includes("_") || r.packages[p.name]),
      empty: t("server.packages.none"),
      find: t("server.packages.find"),
      columns: [
        { name: t("server.packages.label"), value: (p) => p.name },
        { name: t("server.packages.disk"), value: (p) => limit(p.QUOTA, megabytes) },
        { name: t("server.reseller.allowed"), value: (p) => t(rule(p).allowed ? "kit.yes" : "kit.no") },
        { name: t("server.reseller.accounts"), value: (p) => (rule(p).allowed ? limit(rule(p).number) : ""), number: true },
      ],
      actions: (p) => button(t("server.reseller.change"), () => changePackage(p.name, rule(p)), { about: p.name }),
    },
    views.packages,
  );
}

function changePackage(name, rule) {
  ask({
    title: t("server.reseller.packagetitle", { name, user }),
    fields: [
      field({ name: "allowed", label: t("server.reseller.mayuse"), kind: "checkbox", value: Boolean(rule.allowed) }),
      { name: "number", label: t("server.reseller.accounts"), kind: "number", min: 0, value: rule.number, hint: t("server.reseller.accountshint") },
    ],
    submit: t("server.reseller.savelimits"),
    run: async (v) => {
      await whm("setresellerpackagelimit", { user, package: name, allowed: v.allowed ? 1 : 0, ...(v.number ? { number: v.number } : { no_limit: 1 }) });
      say(t("server.reseller.packagesaved", { name }));
      return page.reload;
    },
  });
}

function suspend() {
  ask({
    title: t("server.reseller.suspendtitle", { user }),
    fields: [
      { name: "only", label: t("server.reseller.only"), kind: "checkbox", value: true, hint: t("server.reseller.onlyhint") },
      { name: "reason", label: t("server.account.why"), most: 200, hint: t("server.account.whyhint") },
    ],
    submit: t("server.reseller.suspend"),
    danger: true,
    run: async ({ only, reason }) => {
      await whm("suspendreseller", { user, reason, "reseller-only": only ? 1 : 0 });
      say(t("server.account.nowsuspended", { user }));
      return page.reload;
    },
  });
}

function unsuspend() {
  ask({
    title: t("server.reseller.unsuspendtitle", { user }),
    fields: [{ name: "only", label: t("server.reseller.only"), kind: "checkbox", value: true, hint: t("server.reseller.allhint") }],
    submit: t("server.reseller.unsuspend"),
    run: async ({ only }) => {
      await whm("unsuspendreseller", { user, "reseller-only": only ? 1 : 0 });
      say(t("server.account.unsuspended", { user }));
      return page.reload;
    },
  });
}

function remove() {
  ask({
    title: t("server.reseller.removetitle", { user }),
    text: t("server.reseller.removetext"),
    submit: t("server.reseller.remove"),
    danger: true,
    run: async () => {
      await whm("unsetupreseller", { user });
      return () => location.assign(screenAt("resellers"));
    },
  });
}

function terminate(customers) {
  askTyped({
    word: user,
    title: t("server.reseller.terminatetitle", { user }),
    text: [t("server.reseller.terminatetext"), el("ul", {}, customers.map((a) => el("li", {}, code(a.user), ` ${a.domain}`)))],
    submit: t("server.reseller.terminate"),
    run: async () => {
      say((await whm("terminatereseller", { user, terminatereseller: 0 })).reason === "OK" ? t("server.reseller.terminated", { user }) : t("server.reseller.notall"), "info");
      return page.reload;
    },
  });
}

show(back, page);
