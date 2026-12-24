// What several pages of webmail know about the mailbox.
import { uapi } from "../kit/api.js";
import { mailbox } from "./mail.js";

/** The space in use and the limit, in bytes. The limit is null if there is none. */
export async function space() {
  const boxes = await uapi("Email/list_pops_with_disk", { email: mailbox });
  const own = boxes.find((b) => b.login === mailbox) ?? boxes[0];
  return { used: own._diskused, most: own._diskquota || null };
}

/** `INBOX.Sent.2025` as people know it: without the place that all folders share. */
export const folderName = (name) => name.replace(/^INBOX\./, "").replaceAll(".", " / ");
