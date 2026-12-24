// The answer of the database server about the tables of one database, with a way to repair them.
import { button, code, el, note, t } from "../kit/dom.js";
import { show as showDialog } from "../kit/dialog.js";
import { area, empty } from "../kit/screen.js";
import { table } from "../kit/table.js";

/** `ask(repair)` returns rows of `{ table, kind, text }`. */
export function checkDatabase(name, ask) {
  const run = (repair) =>
    area(async () => {
      const rows = await ask(repair);
      const wrong = rows.some((r) => ["error", "warning"].includes(r.kind.toLowerCase()));
      const again = button(t("dbcheck.repair"), () => result.replaceChildren(run(true)));
      return [
        rows.length > 0 && note(wrong ? "warn" : "good", el("p", {}, t(wrong ? "dbcheck.damaged" : "dbcheck.healthy")), wrong && !repair ? again : null),
        table({
          name: t("dbcheck.title", { name }),
          rows,
          empty: empty(t("dbcheck.notables")),
          columns: [
            { name: t("dbcheck.table"), value: (r) => r.table, show: (r) => code(r.table) },
            { name: t("dbcheck.result"), value: (r) => r.text },
          ],
        }),
      ];
    });
  const result = el("div", {}, run(false));
  showDialog({ title: t("dbcheck.title", { name }), content: result });
}
