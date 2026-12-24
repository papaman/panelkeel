import { badge, code, link, note, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { area, section, show } from "../kit/screen.js";
import { table } from "../kit/table.js";

show(
  section(
    t("customer.team-history.name"),
    { about: t("customer.team-history.explain"), actions: link(t("customer.team-user.back"), screenAt("team")) },
    area(async () => {
      const { enabled, calls } = await uapi("PanelKeelTeam/get_history");
      return [
        !enabled && note("info", t("customer.team-history.off")),
        table({
          name: t("customer.team-history.name"),
          rows: calls,
          empty: t("customer.team-history.none"),
          find: t("customer.team-history.find"),
          columns: [
            { name: t("customer.team-history.time"), value: (e) => -e.time, show: (e) => timeOf(e.time) },
            { name: t("customer.team-history.user"), value: (e) => e.user, show: (e) => code(e.user), wide: true },
            { name: t("customer.team-history.call"), value: (e) => e.call, show: (e) => code(e.call), wide: true },
            { name: t("customer.team-history.version"), value: (e) => e.api_version, number: true },
            { name: t("customer.team-history.origin"), value: (e) => t(e.origin === "token" ? "customer.team-history.token" : "customer.team-history.screen"), show: (e) => badge("info", t(e.origin === "token" ? "customer.team-history.token" : "customer.team-history.screen")) },
          ],
        }),
      ];
    }),
  ),
);
