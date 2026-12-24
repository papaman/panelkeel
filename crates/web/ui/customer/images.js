import { button, bytes, el, link, t } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, path, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const here = query("dir").split("/").filter((p) => p && p !== ".").join("/") || "public_html";
const at = (dir) => screenAt("images", { dir });
const view = memory();
const below = memory();
const KINDS = ["png", "jpg", "gif", "webp", "bmp", "tiff"];
const ending = (name) => name.split(".").at(-1).toLowerCase();
const isPicture = (f) => [...KINDS, "jpeg", "tif"].includes(ending(f.file));
const lastPart = (address) => address.split("/").at(-1);

function way() {
  const parts = here.split("/");
  return path(t("customer.images.path"), parts.map((name, i) => [name, at(parts.slice(0, i + 1).join("/"))]));
}

const everything = area(async () => {
  const { dirs, files } = await uapi("Fileman/list_files", { dir: here });
  const pictures = files.filter(isPicture);
  return [
    way(),
    section(
      t("customer.images.pictures"),
      { about: t("customer.images.picturesabout"), actions: pictures.length > 0 && button(t("customer.images.thumbnails"), thumbnails) },
      table({
        name: t("customer.images.pictures"),
        rows: pictures,
        empty: empty(t("customer.images.none")),
        find: t("customer.images.find"),
        columns: [
          { name: t("customer.images.picture"), value: (f) => f.file, wide: true },
          { name: t("customer.images.size"), value: (f) => Number(f.size), show: (f) => bytes(Number(f.size)), number: true },
        ],
        actions: (f) => [
          button(t("customer.images.resize"), () => resize(f.file), { about: f.file }),
          button(t("customer.images.convert"), () => convert(f.file), { about: f.file }),
        ],
      }, view),
    ),
    section(
      t("customer.images.folders"),
      {},
      table({
        name: t("customer.images.folders"),
        rows: dirs,
        empty: empty(t("customer.images.nofolders")),
        columns: [{ name: t("customer.images.folder"), value: (d) => d.file, show: (d) => link(d.file, at(`${here}/${d.file}`)), wide: true }],
      }, below),
    ),
  ];
});

const file = (name) => `${here}/${name}`;

async function resize(name) {
  let now;
  try {
    now = await uapi("ImageManager/get_dimensions", { image_file: file(name) });
  } catch (error) {
    return say(error.message, "bad");
  }
  const size = { kind: "number", required: true, min: 1 };
  ask({
    title: t("customer.images.resizetitle", { name }),
    text: t("customer.images.now", { width: now.width, height: now.height }),
    fields: [
      { ...size, name: "width", label: t("customer.images.width"), value: now.width },
      { ...size, name: "height", label: t("customer.images.height"), value: now.height },
      { name: "keep", label: t("customer.images.keep"), kind: "code", hint: t("customer.images.keephint"), value: name.replace(/(\.[^.]*)$/, "-original$1") },
    ],
    submit: t("customer.images.resize"),
    run: async (v) => {
      const keep = v.keep ? { save_original_as: file(v.keep) } : {};
      await uapi("ImageManager/resize_image", { image_file: file(name), width: v.width, height: v.height, ...keep });
      say(t("customer.images.resized", { name, width: v.width, height: v.height }));
      return everything.reload;
    },
  });
}

function convert(name) {
  ask({
    title: t("customer.images.converttitle", { name }),
    text: t("customer.images.converttext"),
    fields: [{ name: "type", label: t("customer.images.kind"), kind: "select", options: KINDS.filter((k) => k !== ending(name)).map((k) => [k, k.toUpperCase()]) }],
    submit: t("customer.images.convert"),
    run: async (v) => {
      const { converted_file: made } = await uapi("ImageManager/convert_file", { image_file: file(name), type: v.type });
      say(t("customer.images.converted", { name: lastPart(made) }));
      return everything.reload;
    },
  });
}

function thumbnails() {
  ask({
    title: t("customer.images.thumbnails"),
    text: t("customer.images.thumbnailstext"),
    fields: [{ name: "percent", label: t("customer.images.percent"), kind: "number", required: true, min: 1, max: 100, value: 25 }],
    submit: t("customer.images.make"),
    run: async (v) => {
      const made = await uapi("ImageManager/create_thumbnails", { dir: here, width_percentage: v.percent, height_percentage: v.percent });
      const failed = made.filter((m) => m.failed);
      const count = made.length - failed.length;
      if (failed.length === 0) say(t("customer.images.made", { count }));
      else say(t("customer.images.somefailed", { count, names: failed.map((m) => `${lastPart(m.file)}: ${m.reason}`).join(" ") }), "warn");
      return everything.reload;
    },
  });
}

show(everything);
