import { el, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { area, empty, show } from "../kit/screen.js";
import { lostFiles } from "../shared/lost-files.js";
import { picker } from "../shared/websites.js";

/** Runs a function as the account, with its rights in its own folders. */
const as = (user) => async (name, params) => {
  const [module, call] = name.split("/");
  const { data } = await whm("uapi_cpanel", { "cpanel.user": user, "cpanel.module": module, "cpanel.function": call, ...params });
  if (data.uapi.status !== 1) throw new Error(data.uapi.errors?.[0] ?? t("kit.unknown"));
  return data.uapi.data;
};

show(area(async () => {
  const [sets, accounts] = await Promise.all([whm("backup_set_list_combined"), whm("listaccts", { want: "user,domain" })]);
  // Files come back into a home directory, so the account must exist. A deleted one is restored as a whole.
  const there = accounts.data.acct.filter((a) => sets.data.backup_set[a.user]?.length > 0);
  if (there.length === 0) return empty(t("server.restore-files.none"));
  const files = el("div");
  const which = picker({
    name: "user",
    label: t("frame.user"),
    options: there.map((a) => [a.user, `${a.user} (${a.domain})`]),
    changed: () => draw(),
  });
  const draw = () => files.replaceChildren(lostFiles({ call: as(which.value()), about: t("server.restore-files.filesabout") }));
  draw();
  return [which.box, files];
}));
