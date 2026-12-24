import { button, number, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { choice, forMany } from "../shared/many.js";
import { chosenPrivileges, forResellers, privilegeFields } from "../shared/privileges.js";

const view = memory();
const on = (list) => Object.keys(list.privileges).filter((p) => list.privileges[p]);

const page = area(async () => {
  const [saved, mine, names] = await Promise.all([whm("listacls"), whm("myprivs"), whm("listresellers")]);
  const lists = saved.data.acl;
  const all = ["all", ...Object.keys(mine.data.privileges[0]).filter(forResellers)].sort();
  const adds = () => button(t("server.privilege-lists.create"), () => edit(all), { kind: "main" });
  const { reseller } = names.data;
  return [
    table({
      name: t("server.privilege-lists.name"),
      rows: lists,
      empty: empty(t("server.privilege-lists.none"), adds()),
      create: adds(),
      columns: [
        { name: t("server.privilege-lists.list"), value: (l) => l.name },
        {
          name: t("server.tokens.may"),
          value: (l) => (l.privileges.all ? Infinity : on(l).length),
          show: (l) => (l.privileges.all ? t("server.tokens.everything") : number(on(l).length)),
          number: true,
        },
      ],
      actions: (l) => button(t("server.packages.edit"), () => edit(all, l), { about: l.name }),
    }, view),
    lists.length > 0 && section(
      t("server.privilege-lists.give"),
      { about: t("server.privilege-lists.giveabout") },
      reseller.length ? give(lists, reseller) : t("server.privilege-lists.noresellers"),
    ),
  ];
});

function edit(all, list) {
  ask({
    title: list ? t("server.packages.edittitle", { name: list.name }) : t("server.privilege-lists.create"),
    text: list && t("server.privilege-lists.edittext"),
    fields: [
      !list && { name: "acllist", label: t("server.privilege-lists.list"), required: true, most: 64 },
      ...privilegeFields(all, list ? on(list) : [], t("server.reseller.everything")),
    ],
    submit: t("websites.save"),
    run: async (v) => {
      const name = list?.name ?? v.acllist;
      await whm("saveacllist", { acllist: name, ...Object.fromEntries(chosenPrivileges(v).map((p) => [`acl-${p}`, 1])) });
      say(t("server.privilege-lists.saved", { name }));
      return page.reload;
    },
  });
}

/** What was allowed or refused for single packages goes back to: every package, as many as they like. */
async function freePackages(user) {
  const { packages } = (await whm("panelkeel_reseller", { user })).data.reseller;
  for (const name of Object.keys(packages)) {
    await whm("setresellerpackagelimit", { user, package: name, allowed: 1, no_limit: 1 });
  }
}

function give(lists, resellers) {
  const chosen = choice(resellers);
  return [
    chosen.tools,
    table({
      name: t("server.resellers.name"),
      rows: resellers,
      columns: [{ name: t("server.accounts.user"), value: (r) => r, show: (r) => chosen.box(r) }],
      find: t("server.resellers.find"),
    }),
    form({
      fields: [
        { name: "acllist", label: t("server.privilege-lists.list"), kind: "select", options: lists.map((l) => l.name) },
        { name: "packages", label: t("server.privilege-lists.packages"), kind: "checkbox", hint: t("server.privilege-lists.packageshint") },
      ],
      submit: t("server.privilege-lists.go"),
      run: async ({ acllist, packages }) => {
        await forMany(chosen.names(), async (reseller) => {
          await whm("setacls", { reseller, acllist });
          if (packages) await freePackages(reseller);
        });
        await page.reload();
      },
    }),
  ];
}

show(page);
