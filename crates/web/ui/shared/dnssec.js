// The signatures of one zone. The customer's and the administrator's screen differ only in the calls.
import { badge, button, code, dateOf, el, note, t } from "../kit/dom.js";
import { ask, askTyped, show } from "../kit/dialog.js";
import { copyButton } from "../kit/form.js";
import { area, say, section } from "../kit/screen.js";
import { table } from "../kit/table.js";

// The numbers of RFC 8624's recommended algorithms, best first.
const ALGORITHMS = [["13", "ECDSA P-256 (13)"], ["14", "ECDSA P-384 (14)"], ["8", "RSA/SHA-256 (8)"], ["10", "RSA/SHA-512 (10)"]];
const SHA1 = 1;

/**
 * `server` has load(), which gives the documented details of the zone, start(), stop(),
 * denial(on) for NSEC3, act(name, parameters) for the functions of one key, and changed().
 */
export function dnssec(zone, server) {
  const page = area(async () => {
    const { keys: byTag, nsec_details: nsec } = await server.load();
    const keys = Object.values(byTag);
    if (keys.length === 0) {
      return [
        el("p", {}, badge("", t("dnssec.off")), " ", t("dnssec.offabout")),
        el("div", { class: "row" }, button(t("dnssec.start"), () => start(), { kind: "main" })),
      ];
    }
    const nsec3 = nsec.nsec_version === "NSEC3";
    const active = keys.some((k) => k.active);
    const digests = keys.flatMap((k) => (k.digests ?? []).filter((d) => d.algo_num !== SHA1).map((d) => ({ key: k, ...d })));
    return [
      active ? el("p", {}, badge("good", t("dnssec.on")), " ", t("dnssec.onabout")) : note("bad", el("p", {}, t("dnssec.nokey"))),
      el("div", { class: "row" }, button(t("dnssec.stop"), () => stop(), { kind: "danger" })),
      section(
        t("dnssec.ds"),
        { about: t("dnssec.dsabout") },
        table({
          name: t("dnssec.ds"),
          rows: digests,
          empty: t("dnssec.nods"),
          columns: [
            { name: t("dnssec.tag"), value: (d) => d.key.key_tag, show: (d) => code(String(d.key.key_tag)) },
            { name: t("dnssec.algorithm"), value: (d) => `${d.key.algo_num} ${d.key.algo_tag}` },
            { name: t("dnssec.digesttype"), value: (d) => `${d.algo_num} (${d.algo_desc})` },
            { name: t("dnssec.digest"), value: (d) => d.digest, show: (d) => code(d.digest), wide: true },
          ],
          actions: (d) => [copyButton(() => d.digest, `${d.key.key_tag} ${d.algo_desc}`)],
        }),
      ),
      section(
        t("dnssec.keys"),
        { about: t("dnssec.keysabout"), actions: button(t("dnssec.add"), () => add()) },
        table({
          name: t("dnssec.keys"),
          rows: keys,
          empty: "",
          columns: [
            { name: t("dnssec.tag"), value: (k) => k.key_tag, show: (k) => code(String(k.key_tag)) },
            { name: t("dnssec.signs"), value: (k) => t(k.flags === 257 ? "dnssec.signskeys" : "dnssec.signszone") },
            { name: t("dnssec.algorithm"), value: (k) => `${k.algo_num} ${k.algo_tag}` },
            {
              name: t("dnssec.state"),
              value: (k) => t(k.active ? "dnssec.active" : "dnssec.inactive"),
              show: (k) => badge(k.active ? "good" : "", t(k.active ? "dnssec.active" : "dnssec.inactive")),
            },
            { name: t("dnssec.created"), value: (k) => k.created, show: (k) => (Number(k.created) ? dateOf(Number(k.created)) : "") },
          ],
          actions: (k) => [
            button(t("dnssec.public"), () => showPublic(k), { about: String(k.key_tag) }),
            k.active
              ? button(t("dnssec.deactivate"), () => deactivate(k), { about: String(k.key_tag) })
              : button(t("dnssec.activate"), () => act("activate_zone_key", k, "dnssec.activated"), { about: String(k.key_tag) }),
            button(t("dnssec.remove"), () => remove(k), { about: String(k.key_tag), kind: "danger" }),
          ],
        }),
      ),
      section(
        t("dnssec.missing"),
        { about: t(nsec3 ? "dnssec.nsec3about" : "dnssec.nsecabout"), actions: button(t(nsec3 ? "dnssec.usensec" : "dnssec.usensec3"), () => denial(!nsec3)) },
      ),
    ];
  });

  const again = (text) => {
    say(text);
    server.changed?.();
    return page.reload;
  };

  // A button without a question still has to say what went wrong.
  async function direct(work, text) {
    try {
      await work();
      await again(text)();
    } catch (error) {
      say(error.message, "bad");
    }
  }
  const start = () => direct(server.start, t("dnssec.started", { zone }));
  const denial = (on) => direct(() => server.denial(on), t(on ? "dnssec.isnsec3" : "dnssec.isnsec"));
  const act = (name, key, said) => direct(() => server.act(name, { key_id: key.key_id }), t(said, { tag: key.key_tag }));

  function stop() {
    askTyped({
      word: zone,
      title: t("dnssec.stoptitle", { zone }),
      text: t("dnssec.stoptext"),
      submit: t("dnssec.stop"),
      run: async () => {
        await server.stop();
        return again(t("dnssec.stopped", { zone }));
      },
    });
  }

  function add() {
    ask({
      title: t("dnssec.add"),
      text: t("dnssec.addtext"),
      fields: [
        { name: "key_type", label: t("dnssec.signs"), kind: "select", options: [["ksk", t("dnssec.signskeys")], ["zsk", t("dnssec.signszone")]] },
        { name: "algo_num", label: t("dnssec.algorithm"), kind: "select", options: ALGORITHMS },
        { name: "active", label: t("dnssec.atonce"), kind: "checkbox", value: true },
      ],
      submit: t("dnssec.add"),
      run: async (v) => {
        await server.act("add_zone_key", { ...v, active: v.active ? 1 : 0 });
        return again(t("dnssec.added"));
      },
    });
  }

  function deactivate(key) {
    ask({
      title: t("dnssec.deactivatetitle", { tag: key.key_tag }),
      text: t("dnssec.keywarning"),
      submit: t("dnssec.deactivate"),
      danger: true,
      run: async () => {
        await server.act("deactivate_zone_key", { key_id: key.key_id });
        return again(t("dnssec.deactivated", { tag: key.key_tag }));
      },
    });
  }

  function remove(key) {
    askTyped({
      word: String(key.key_tag),
      title: t("dnssec.removetitle", { tag: key.key_tag }),
      text: [t("dnssec.keywarning"), t("dnssec.removetext")],
      submit: t("dnssec.remove"),
      run: async () => {
        await server.act("remove_zone_key", { key_id: key.key_id });
        return again(t("dnssec.removed", { tag: key.key_tag }));
      },
    });
  }

  async function showPublic(key) {
    try {
      const { dnskey } = await server.act("export_zone_dnskey", { key_id: key.key_id });
      show({
        title: t("dnssec.publictitle", { tag: key.key_tag }),
        content: [el("p", {}, t("dnssec.publictext")), el("div", { class: "secret" }, code(dnskey), copyButton(() => dnskey, t("dnssec.public")))],
      });
    } catch (error) {
      say(error.message, "bad");
    }
  }
  return page;
}

/** What set_nsec3 asks for: the values that RFC 9276 recommends. */
export const NSEC3 = { nsec3_iterations: 0, nsec3_salt: "-", nsec3_narrow: 0, nsec3_opt_out: 0 };
