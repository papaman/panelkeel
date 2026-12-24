// Calls the same public functions as everyone else: UAPI and API 1.
import { t } from "./dom.js";

/** `/cpsess##########`, the security token that every call needs. */
export const base = `/${location.pathname.split("/")[1]}`;

/** The address of a screen. */
export function screenAt(path, query = {}) {
  const text = new URLSearchParams(query).toString();
  return `${base}/${path}${text && `?${text}`}`;
}

export class SignedOut extends Error {}

const later = new Set();
/** Runs `f` when the server no longer accepts the session. */
export const whenSignedOut = (f) => later.add(f);

/** Values may be lists: `{ acl: ["a", "b"] }` becomes `acl-0=a&acl-1=b`. Empty ones stay out, unless they mean something. */
function form(params, empty = false) {
  const out = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || (value === "" && !empty)) continue;
    if (Array.isArray(value)) value.forEach((v, i) => out.append(`${key}-${i}`, v));
    else out.append(key, value);
  }
  return out;
}

async function post(address, params, empty) {
  let response, answer;
  try {
    // Parameters travel in the body, so that no password is part of an address.
    response = await fetch(base + address, { method: "POST", body: form(params, empty) });
    answer = await response.json();
  } catch {
    throw new Error(t("kit.unreachable"));
  }
  if (response.status === 403) {
    later.forEach((f) => f());
    throw new SignedOut(t("kit.signedout.title"));
  }
  return answer;
}

/** The answer as the server gave it, also after a failure. For people who try functions. */
export const whole = (address, params) => post(address, params, true);

/** Like `uapi`, with what the server wants the caller to know: `{ data, notes, metadata }`. */
export async function uapiWithNotes(name, params = {}, { empty = false } = {}) {
  const answer = await post(`/execute/${name}`, params, empty);
  if (answer.status !== 1) {
    // Some functions name the reason too, so that a screen can offer what helps.
    throw Object.assign(new Error(answer.errors?.[0] ?? t("kit.unknown")), { category: answer.metadata?.error_category });
  }
  return { data: answer.data, metadata: answer.metadata ?? {}, notes: [...(answer.warnings ?? []), ...(answer.messages ?? [])] };
}

/** uapi("Mysql/list_databases", {...}) returns `data`, or throws the first error. With `{ empty: true }`, empty values are sent too. */
export const uapi = async (name, params, options) => (await uapiWithNotes(name, params, options)).data;

/** whm("listaccts", {...}) returns the whole answer, or throws its reason. `empty` is as above. */
export async function whm(name, params = {}, { empty = false } = {}) {
  const answer = await post(`/json-api/${name}`, { ...params, "api.version": 1 }, empty);
  if (answer.metadata?.result !== 1) throw new Error(answer.metadata?.reason ?? t("kit.unknown"));
  return { data: answer.data ?? {}, reason: answer.metadata.reason, output: answer.metadata.output?.raw ?? "", answer };
}

/** api2("Cron", "listcron", {...}) calls the older API, for what UAPI does not have. Returns its rows. */
export async function api2(module, name, params = {}, { empty = false } = {}) {
  const answer = await post("/json-api/cpanel", {
    ...params, cpanel_jsonapi_apiversion: 2, cpanel_jsonapi_module: module, cpanel_jsonapi_func: name,
  }, empty);
  const result = answer.cpanelresult;
  if (result?.event?.result !== 1 || result.error) throw new Error(result?.error ?? t("kit.unknown"));
  return result.data ?? [];
}

/**
 * Sends files to a folder and says how far it is, from 0 to 1. Returns a row for each file, with
 * `status` and `reason`. Only this older way to ask tells how much was sent.
 */
export function upload(dir, files, { overwrite = false, progress = () => {} } = {}) {
  const body = new FormData();
  body.append("dir", dir);
  body.append("overwrite", overwrite ? "1" : "0");
  files.forEach((file, i) => body.append(`file-${i + 1}`, file, file.name));
  return new Promise((done, fail) => {
    const request = new XMLHttpRequest();
    request.open("POST", `${base}/execute/Fileman/upload_files`);
    request.responseType = "json";
    request.upload.addEventListener("progress", (e) => e.lengthComputable && progress(e.loaded / e.total));
    request.addEventListener("error", () => fail(new Error(t("kit.unreachable"))));
    request.addEventListener("load", () => {
      if (request.status === 403) {
        later.forEach((f) => f());
        return fail(new SignedOut(t("kit.signedout.title")));
      }
      const rows = request.response?.data?.uploads;
      if (!rows) return fail(new Error(request.response?.errors?.[0] ?? t("kit.unknown")));
      done(rows);
    });
    request.send(body);
  });
}
