import { button, code, el, megabytes, number, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { scale } from "../kit/gauge.js";
import { area, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();

const page = area(async () => {
  const [disks, accounts] = await Promise.all([whm("panelkeel_home_roots"), whm("listaccts", { want: "user,domain,diskused,partition" })]);
  const { roots } = disks.data;
  const at = (a) => `/${a.partition}`;
  return [
    section(
      t("server.home-folders.places"),
      { about: t("server.home-folders.placesabout") },
      table({
        name: t("server.home-folders.places"),
        rows: roots,
        empty: t("server.home-folders.noplaces"),
        columns: [
          { name: t("server.home-folders.place"), value: (r) => r.path, show: (r) => code(r.path) },
          { name: t("server.home-folders.free"), value: (r) => r.free_mb, show: (r) => [megabytes(r.free_mb), scale(r.total_mb - r.free_mb, r.total_mb)] },
          { name: t("server.accounts.name"), value: (r) => r.accounts, show: (r) => number(r.accounts), number: true },
        ],
      }),
    ),
    section(
      t("server.accounts.name"),
      { about: t(roots.length > 1 ? "server.home-folders.about2" : "server.home-folders.oneplace") },
      table({
        name: t("server.accounts.name"),
        rows: accounts.data.acct,
        empty: t("server.accounts.none"),
        find: t("server.accounts.find"),
        columns: [
          { name: t("server.accounts.domain"), value: (a) => a.domain },
          { name: t("server.accounts.user"), value: (a) => a.user },
          { name: t("server.home-folders.place"), value: at, show: (a) => code(at(a)) },
          { name: t("server.disk-limits.used"), value: (a) => parseFloat(a.diskused) || 0, show: (a) => megabytes(parseFloat(a.diskused) || 0), number: true },
        ],
        actions: (a) => {
          const others = roots.filter((r) => r.path !== at(a));
          return others.length > 0 && button(t("server.home-folders.move"), () => move(a, others), { about: a.domain });
        },
      }, view),
    ),
  ];
});

function move(a, others) {
  ask({
    title: t("server.home-folders.title", { user: a.user }),
    text: t("server.home-folders.text"),
    fields: [{ name: "root", label: t("server.home-folders.to"), kind: "select", options: others.map((r) => [r.path, `${r.path} (${t("kit.free", { amount: megabytes(r.free_mb) })})`]) }],
    submit: t("server.home-folders.move"),
    run: async ({ root }) => {
      const { home, notes } = (await whm("panelkeel_move_home", { user: a.user, root })).data;
      say(t("server.home-folders.moved", { user: a.user, home }));
      return async () => {
        await page.reload();
        if (notes.length) showDialog({ title: t("server.home-folders.notes"), content: el("ul", { class: "plain" }, notes.map((n) => el("li", {}, n))) });
      };
    },
  });
}

show(page);
