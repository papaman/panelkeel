import { uapi, uapiWithNotes } from "../kit/api.js";
import { show } from "../kit/screen.js";
import { deliveries } from "../shared/deliveries.js";
import { mailbox } from "../shared/mail.js";

show(deliveries({
  search: async (filter) => {
    const { data, notes } = await uapiWithNotes("PanelKeelMail/deliveries", filter);
    return { rows: data, cut: notes.length > 0 };
  },
  trace: (recipient) => uapi("Email/trace_delivery", { recipient }),
  address: mailbox,
}));
