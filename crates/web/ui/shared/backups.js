// What both sides need for backups.
import { button, dateOf, el, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { show as showDialog } from "../kit/dialog.js";

/** `2026-12-31` has no time zone, so noon keeps it the same day everywhere. */
export const dayOf = (date) => dateOf(`${date}T12:00:00`);

/** The address that a browser saves from. */
export const download = (what, name) => screenAt("download", name ? { what, name } : { what });

/** A job's log, with a button to read it again while the job runs. */
export async function showLog(call, params, title) {
  const text = el("pre", { tabindex: "0", role: "region", "aria-label": title });
  const read = async () => {
    try {
      text.replaceChildren((await whm(call, params)).data.log || t("server.backup-restore.nolog"));
    } catch (error) {
      text.replaceChildren(error.message);
    }
  };
  await read();
  showDialog({ title, content: [text, button(t("server.backup-restore.readagain"), read)] });
}
