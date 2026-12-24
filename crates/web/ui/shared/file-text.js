// Reads and writes the text of one file, for the editors.
import { t } from "../kit/dom.js";
import { uapi, upload } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { say } from "../kit/screen.js";

/** A form with more is not accepted. */
const MOST_FORM = 400 * 1024;

/** `{ text, charset, save(text) }`. `text` has one kind of line end, and `save` brings the file's own back. */
export async function openText(dir, file) {
  const path = dir ? `${dir}/${file}` : file;
  const changed = async () => (await uapi("Fileman/get_file_information", { path })).mtime;
  let time = await changed();
  const read = await uapi("Fileman/get_file_content", { dir: dir || "/", file, update_html_document_encoding: 0 });
  // A text field knows one kind of line end only.
  const windows = read.content.includes("\r\n") && !/[^\r]\n/.test(read.content);

  async function write(text) {
    const content = windows ? text.replace(/\n/g, "\r\n") : text;
    const utf8 = /^(utf-8|us-ascii)$/i.test(read.from_charset);
    if (utf8 && encodeURIComponent(content).length > MOST_FORM) {
      const [row] = await upload(dir || "/", [new File([content], file)], { overwrite: true });
      if (row.status !== 1) throw new Error(row.reason);
    } else {
      await uapi("Fileman/save_file_content", { dir: dir || "/", file, content, to_charset: utf8 ? "UTF-8" : read.from_charset, fallback: 0 });
    }
    time = await changed();
    say(t("customer.edit-file.saved", { name: file }));
  }

  return {
    text: windows ? read.content.replace(/\r\n/g, "\n") : read.content,
    charset: read.from_charset,
    /** Asks first if somebody else changed the file. `then` runs once it is saved. */
    save: async (text, then) => {
      const all = async () => {
        await write(text);
        then();
      };
      if ((await changed()) === time) return all();
      ask({
        title: t("customer.edit-file.changedtitle", { name: file }),
        text: t("customer.edit-file.changedtext"),
        submit: t("customer.edit-file.anyway"),
        danger: true,
        run: all,
      });
    },
  };
}
