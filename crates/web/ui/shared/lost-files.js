// Single files and folders from the server's backups, for the customer and for the administrator.
import { button, bytes, code, el, t } from "../kit/dom.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { dayOf } from "./backups.js";

/** `call(name, parameters)` runs a function of UAPI for the account. */
export function lostFiles({ call, about = t("lostfiles.about") }) {
  let folder = "/";
  let view = memory();
  const go = (to) => () => {
    [folder, view] = [to, memory()];
    files.reload();
  };

  /** The folders above, each to go back to. */
  const trail = () => {
    const names = folder.split("/").filter(Boolean);
    const steps = names.map((name, i) => [name, `/${names.slice(0, i + 1).join("/")}/`]);
    return el("div", { class: "row" }, [[t("lostfiles.top"), "/"], ...steps].map(([name, to]) => button(name, go(to), { kind: "quiet" })));
  };

  const files = area(async () => {
    const found = await call("Restore/directory_listing", { path: folder });
    const kinds = { dir: t("lostfiles.isfolder"), file: t("lostfiles.isfile"), symlink: t("lostfiles.islink"), unknown: t("lostfiles.isother") };
    return section(
      t("lostfiles.title"),
      { about },
      folder !== "/" && trail(),
      table(
        {
          name: t("lostfiles.title"),
          rows: found,
          empty: empty(t("lostfiles.none")),
          find: t("lostfiles.find"),
          columns: [
            { name: t("lostfiles.name"), value: (f) => f.name, show: (f) => (f.type === "dir" ? button(f.name, go(`${folder}${f.name}/`), { kind: "quiet code" }) : code(f.name)) },
            { name: t("lostfiles.type"), value: (f) => kinds[f.type] },
            { name: t("lostfiles.now"), value: (f) => t(f.exists ? "lostfiles.there" : "lostfiles.gone") },
          ],
          actions: (f) => button(t("lostfiles.versions"), () => versions(folder + f.name), { about: f.name }),
        },
        view,
      ),
    );
  });

  async function versions(path) {
    let found;
    try {
      found = await call("Restore/query_file_info", { path, exists: 1 });
    } catch (error) {
      return say(error.message, "bad");
    }
    if (found.length === 0) return say(t("lostfiles.noversions"), "bad");
    const text = (v) => [dayOf(v.backupDate).textContent, v.fileSize === undefined ? "" : `(${bytes(v.fileSize)})`].join(" ");
    const exists = Boolean(found[0].exists);
    ask({
      title: t("lostfiles.versionstitle", { path }),
      text: exists ? t("lostfiles.exists") : null,
      fields: [
        { name: "id", label: t("lostfiles.from"), kind: "select", options: found.map((v) => [v.backupID, text(v)]) },
        exists && { name: "overwrite", label: t("lostfiles.overwrite"), kind: "checkbox", required: true },
      ],
      submit: t("lostfiles.putback"),
      danger: exists,
      run: async ({ id, overwrite }) => {
        await call("Restore/restore_file", { backupID: id, path, overwrite: overwrite ? 1 : 0 });
        say(t("lostfiles.restored", { path }));
        return files.reload;
      },
    });
  }

  return files;
}
