import { badge, button, limit, megabytes, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { HIGH, scale } from "../kit/gauge.js";
import { area, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory({ sort: 3, down: true });
const used = (a) => parseFloat(a.diskused) || 0;
const most = (a) => (a.disklimit === "unlimited" ? Infinity : parseFloat(a.disklimit));
const part = (a) => used(a) / most(a);
const shown = (a) => limit(most(a) === Infinity ? "unlimited" : most(a), megabytes);

const list = area(async () => {
  const all = (await whm("listaccts", { want: "user,domain,diskused,disklimit" })).data.acct;
  return table({
    name: t("server.disk-limits.name"),
    rows: all,
    empty: t("server.accounts.none"),
    find: t("server.accounts.find"),
    filter: {
      label: t("server.disk-limits.which"),
      options: [["", t("server.accounts.all")], ["over", t("server.disk-limits.over")], ["near", t("server.disk-limits.near")]],
      test: (a, which) => part(a) >= (which === "over" ? 1 : HIGH),
    },
    columns: [
      { name: t("server.accounts.domain"), value: (a) => a.domain },
      { name: t("server.accounts.user"), value: (a) => a.user },
      { name: t("server.disk-limits.limit"), value: most, show: shown, number: true },
      {
        name: t("server.disk-limits.used"),
        value: part,
        show: (a) => [megabytes(used(a)), most(a) !== Infinity && scale(used(a), most(a)), part(a) >= 1 && badge("bad", t("server.disk-limits.full"))].filter(Boolean),
      },
    ],
    actions: (a) => button(t("server.disk-limits.change"), () => change(a), { about: a.domain }),
  }, view);
});

function change(a) {
  ask({
    title: t("server.disk-limits.title", { user: a.user }),
    text: t("server.disk-limits.text", { used: megabytes(used(a)) }),
    fields: [{ name: "quota", label: t("server.disk-limits.megabytes"), kind: "number", min: 1, value: most(a) === Infinity ? "" : most(a), hint: t("server.bandwidth.hint") }],
    submit: t("websites.save"),
    run: async ({ quota }) => {
      const { reason } = await whm("editquota", { user: a.user, quota: quota || "unlimited" });
      say(quota ? t("server.disk-limits.changed", { user: a.user, limit: megabytes(quota) }) : t("server.disk-limits.lifted", { user: a.user }));
      // The server may keep the number without being able to enforce it.
      if (reason !== "Set quota for user.") say(reason, "info");
      return list.reload;
    },
  });
}

show(list);
