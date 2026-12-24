import { may } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { show } from "../kit/screen.js";
import { deliveries } from "../shared/deliveries.js";

show(deliveries(
  {
    search: async (filter) => {
      const { data, reason } = await whm("panelkeel_mail_deliveries", filter);
      return { rows: data.records, cut: reason !== "OK" };
    },
    trace: may("mailcheck") && (async (address) => (await whm("panelkeel_mail_route", { address })).data.route),
  },
  { people: true },
));
