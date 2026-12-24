import { button, code, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const blocked = area(async () =>
  section(
    t("customer.blocked-visitors.list"),
    { about: t("customer.blocked-visitors.listabout"), actions: button(t("customer.blocked-visitors.add"), add, { kind: "main" }) },
    table(
      {
        name: t("customer.blocked-visitors.list"),
        rows: await uapi("DenyIp/listdenyips"),
        empty: empty(t("customer.blocked-visitors.none")),
        find: t("customer.blocked-visitors.find"),
        columns: [
          { name: t("customer.blocked-visitors.address"), value: (b) => b.ip, show: (b) => code(b.ip) },
          { name: t("customer.blocked-visitors.from"), value: (b) => b.start, show: (b) => code(b.start) },
          { name: t("customer.blocked-visitors.to"), value: (b) => b.end, show: (b) => code(b.end) },
        ],
        actions: (b) => button(t("customer.blocked-visitors.remove"), () => remove(b), { about: b.ip }),
      },
      view,
    ),
  ),
);

function add() {
  ask({
    title: t("customer.blocked-visitors.add"),
    text: t("customer.blocked-visitors.addtext"),
    fields: [{
      name: "ip",
      label: t("customer.blocked-visitors.address"),
      kind: "code",
      required: true,
      hint: t("customer.blocked-visitors.hint"),
    }],
    submit: t("customer.blocked-visitors.go"),
    run: async ({ ip }) => {
      await uapi("BlockIP/add_ip", { ip });
      say(t("customer.blocked-visitors.added", { ip }));
      return blocked.reload;
    },
  });
}

async function remove({ ip, range }) {
  try {
    await uapi("BlockIP/remove_ip", { ip: range });
    say(t("customer.blocked-visitors.removed", { ip }));
  } catch (error) {
    say(error.message, "bad");
  }
  await blocked.reload();
}

show(blocked);
