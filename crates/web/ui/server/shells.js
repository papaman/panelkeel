import { badge, code, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { choice, forMany } from "../shared/many.js";
import { SHELLS, shellOptions } from "../shared/shells.js";

const view = memory();
const KINDS = ["info", "good", "warn"];

const list = area(async () => {
  const all = (await whm("listaccts", { want: "user,domain,shell" })).data.acct;
  const chosen = choice(all.map((a) => a.user));
  const at = (a) => SHELLS.findIndex(([path]) => path === a.shell);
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
        {
          name: t("server.account.shell"),
          value: (a) => SHELLS[at(a)]?.[1] ?? a.shell,
          show: (a) => (SHELLS[at(a)] ? badge(KINDS[at(a)], SHELLS[at(a)][1]) : code(a.shell)),
          wide: true,
        },
      ],
    }, view),
    section(
      t("server.account.changeshell"),
      { about: t("server.account.shellabout") },
      form({
        fields: [{ name: "shell", label: t("server.account.shell"), kind: "select", options: shellOptions() }],
        submit: t("server.account.changeshell"),
        run: async ({ shell }) => {
          await forMany(chosen.names(), (user) => whm("modifyacct", { user, shell }));
          await list.reload();
        },
      }),
    ),
  ];
});

show(list);
