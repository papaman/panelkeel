// What the database server does at this moment.
import { button, code, number, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { area, empty, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory({ sort: 4, down: true });

const everything = area(async () => {
  const { processes } = (await whm("panelkeel_database_processes")).data;
  return section(
    t("server.database-queries.queries"),
    { about: t("server.database-queries.queriesabout"), actions: button(t("server.database-queries.reload"), () => everything.reload()) },
    table(
      {
        name: t("server.database-queries.queries"),
        rows: processes,
        empty: empty(t("server.database-queries.none")),
        find: t("server.database-queries.find"),
        columns: [
          { name: t("server.database-queries.id"), value: (p) => p.id, show: (p) => String(p.id) },
          { name: t("server.database-queries.user"), value: (p) => p.user, show: (p) => code(p.user) },
          { name: t("server.database-queries.host"), value: (p) => p.host },
          { name: t("server.database-queries.database"), value: (p) => p.database, show: (p) => p.database && code(p.database) },
          { name: t("server.database-queries.seconds"), value: (p) => p.seconds, show: (p) => number(p.seconds) },
          { name: t("server.database-queries.command"), value: (p) => p.command },
          { name: t("server.database-queries.state"), value: (p) => p.state },
          { name: t("server.database-queries.statement"), value: (p) => p.statement, show: (p) => p.statement && code(p.statement), wide: true },
        ],
      },
      view,
    ),
  );
});

show(everything);
