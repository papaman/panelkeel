import { badge, button, code, each, el, link, many, may, note, number, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask, show as open } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailbox } from "../shared/mail.js";

const PAGE = 500;
/** More would make the page slow. The search on the server finds the others. */
const MOST = 2000;
/** What one call of the function takes. */
const AT_ONCE = 100;
const list = query("list");
const call = (name, params = {}) => uapi(`PanelKeelLists/${name}`, { list, ...params });
const views = { posts: memory(), people: memory(), members: memory(), owners: memory(), delegates: memory() };
const POSTS = [
  ["accept", t("customer.mailing-list.accepted")],
  ["hold", t("customer.mailing-list.held")],
  ["reject", t("customer.mailing-list.rejected")],
  ["discard", t("customer.mailing-list.discarded")],
];
const JOINS = [
  ["confirm", t("customer.mailing-list.confirm")],
  ["approve", t("customer.mailing-list.approve")],
  ["both", t("customer.mailing-list.both")],
];
const word = (words, key) => words.find(([k]) => k === key)?.[1] ?? key;

const waiting = area(async () => {
  const { posts, applicants, total } = await call("list_waiting");
  return [
    section(
      t("customer.mailing-list.posts"),
      { about: t("customer.mailing-list.postsabout") },
      total > posts.length && note("info", t("customer.mailing-list.first", { shown: number(posts.length), total: number(total) })),
      table(
        {
          name: t("customer.mailing-list.posts"),
          rows: posts,
          empty: empty(t("customer.mailing-list.noposts")),
          columns: [
            { name: t("customer.mailing-list.from"), value: (p) => p.sender, show: (p) => code(p.sender) },
            { name: t("customer.mailing-list.subject"), value: (p) => p.subject, wide: true },
            { name: t("customer.mailing-list.why"), value: (p) => p.reason, wide: true },
            { name: t("customer.mailing-list.since"), value: (p) => p.at, show: (p) => timeOf(p.at) },
          ],
          actions: (p) => [
            button(t("customer.mailing-list.read"), () => read(p), { about: p.subject }),
            button(t("customer.mailing-list.send"), () => decide(p, "accept", t("customer.mailing-list.sent")), { about: p.subject }),
            button(t("customer.mailing-list.refuse"), () => refuse(p), { about: p.subject, kind: "danger" }),
          ],
        },
        views.posts,
      ),
    ),
    applicants.length > 0 && section(
      t("customer.mailing-list.people"),
      { about: t("customer.mailing-list.peopleabout") },
      table(
        {
          name: t("customer.mailing-list.people"),
          rows: applicants,
          columns: [
            { name: t("email.address"), value: (a) => a.address, show: (a) => code(a.address) },
            { name: t("customer.mailing-list.since"), value: (a) => a.at, show: (a) => timeOf(a.at) },
          ],
          actions: (a) => [
            button(t("customer.mailing-list.letin"), () => admit(a, "accept", t("customer.mailing-list.joined", a)), { about: a.address }),
            button(t("customer.mailing-list.decline"), () => admit(a, "reject", t("customer.mailing-list.declined", a)), { about: a.address, kind: "danger" }),
          ],
        },
        views.people,
      ),
    ),
  ];
});

const read = (p) => open({ title: p.subject || t("customer.mailing-list.read"), content: el("pre", { tabindex: "0", "aria-label": t("customer.mailing-list.read") }, p.text) });

async function tell(work, done, after) {
  try {
    await work();
    say(done);
  } catch (error) {
    say(error.message, "bad");
  }
  await Promise.all(after.map((a) => a.reload()));
}

const decide = (p, decision, done) => tell(() => call("decide_post", { id: p.id, decision }), done, [waiting]);
const admit = (a, decision, done) => tell(() => call("decide_applicant", { token: a.token, decision }), done, [waiting, members]);

function refuse(p) {
  ask({
    title: t("customer.mailing-list.refusetitle"),
    text: el("p", {}, el("q", {}, p.subject), " ", code(p.sender)),
    fields: [
      {
        name: "decision",
        label: t("customer.mailing-list.tell"),
        kind: "select",
        options: [
          ["discard", t("customer.mailing-list.silently")],
          ["reject", t("customer.mailing-list.tellsender")],
        ],
        hint: t("customer.mailing-list.tellhint"),
      },
    ],
    submit: t("customer.mailing-list.refuse"),
    danger: true,
    run: async ({ decision }) => {
      await call("decide_post", { id: p.id, decision });
      say(t("customer.mailing-list.refused"));
      return waiting.reload;
    },
  });
}

let search = "";
const members = area(async () => {
  const load = (page) => call("list_members", { page, count: PAGE, search });
  const first = await load(1);
  const pages = Math.ceil(Math.min(first.total, MOST) / PAGE);
  const more = await each(Array.from({ length: Math.max(0, pages - 1) }, (_, i) => i + 2), load);
  const rows = [first, ...more].flatMap((p) => p.members);
  const add = () => button(t("customer.mailing-list.add"), () => addMembers(), { kind: "main" });
  return section(
    t("customer.mailing-lists.members"),
    { about: many("customer.mailing-list.count", first.total) },
    (search || first.total > rows.length) && note(
      "info",
      el("p", {}, search ? t("customer.mailing-list.searched", { search }) : t("customer.mailing-list.first", { shown: number(rows.length), total: number(first.total) })),
      search
        ? button(t("customer.mailing-list.all"), () => { search = ""; members.reload(); })
        : button(t("customer.mailing-list.search"), searchAll),
    ),
    table(
      {
        name: t("customer.mailing-lists.members"),
        rows,
        empty: empty(t("customer.mailing-list.nomembers"), add()),
        find: t("customer.mailing-list.find"),
        create: add(),
        columns: [
          { name: t("email.address"), value: (m) => m.address, show: (m) => code(m.address), wide: true },
          { name: t("customer.mailing-list.itsposts"), value: (m) => (m.posts ? word(POSTS, m.posts) : t("customer.mailing-list.asall")) },
          {
            name: t("customer.mailing-list.receives"),
            value: (m) => (m.stopped ? t("customer.mailing-list.stopped") : t("kit.yes")),
            show: (m) => (m.stopped ? badge("warn", t("customer.mailing-list.stopped")) : t("kit.yes")),
          },
        ],
        actions: (m) => [
          m.stopped === 1 && button(t("customer.mailing-list.resume"), () => tell(() => call("set_member", { address: m.address, resume: 1 }), t("customer.mailing-list.resumed", m), [members]), { about: m.address }),
          button(t("customer.mailing-list.change"), () => changeMember(m), { about: m.address }),
          button(t("customer.mailing-list.remove"), () => removePerson(m.address, "member"), { about: m.address, kind: "danger" }),
        ],
      },
      views.members,
    ),
  );
});

function searchAll() {
  ask({
    title: t("customer.mailing-list.search"),
    fields: [{ name: "search", label: t("customer.mailing-list.part"), kind: "code", required: true, most: 254 }],
    submit: t("customer.mailing-list.search"),
    run: (v) => {
      search = v.search;
      return members.reload;
    },
  });
}

function addMembers() {
  ask({
    title: t("customer.mailing-list.add"),
    fields: [
      { name: "addresses", label: t("customer.mailing-list.addresses"), kind: "textarea", required: true, hint: t("customer.mailing-list.addresseshint") },
      {
        name: "how",
        label: t("customer.mailing-list.how"),
        kind: "select",
        options: [
          ["invite", t("customer.mailing-list.invite")],
          ["welcome", t("customer.mailing-list.welcome")],
          ["silent", t("customer.mailing-list.silent")],
        ],
        hint: t("customer.mailing-list.howhint"),
      },
    ],
    submit: t("customer.mailing-list.add"),
    run: async ({ addresses, how }) => {
      const given = addresses.split(/[\s,;]+/).filter(Boolean);
      const refused = [];
      // One after the other, so that an error says where to go on.
      for (let at = 0; at < given.length; at += AT_ONCE) {
        try {
          refused.push(...(await call("add_members", { address: given.slice(at, at + AT_ONCE), how })).refused);
        } catch (error) {
          if (at > 0) throw new Error(t("customer.mailing-list.partly", { count: number(at), next: given[at], error: error.message }));
          throw error;
        }
      }
      say(many(how === "invite" ? "customer.mailing-list.invited" : "customer.mailing-list.added", given.length - refused.length));
      return async () => {
        if (refused.length > 0) {
          const rows = refused.map((r) => el("li", {}, code(r.address), " ", r.reason));
          open({ title: t("customer.mailing-list.notadded"), content: el("ul", {}, rows) });
        }
        await members.reload();
      };
    },
  });
}

function changeMember(m) {
  ask({
    title: m.address,
    fields: [
      {
        name: "posts",
        label: t("customer.mailing-list.itsposts"),
        kind: "select",
        options: [["default", t("customer.mailing-list.asall")], ...POSTS],
        value: m.posts ?? "default",
      },
    ],
    submit: t("customer.mailing-list.save"),
    run: async ({ posts }) => {
      await call("set_member", { address: m.address, posts });
      say(t("customer.mailing-list.saved"));
      return members.reload;
    },
  });
}

function removePerson(address, role) {
  ask({
    title: t("customer.mailing-list.removetitle", { address }),
    text: t(role === "owner" ? "customer.mailing-list.removeowner" : "customer.mailing-list.removetext"),
    submit: t("customer.mailing-list.remove"),
    danger: true,
    run: async () => {
      await call("remove_member", { address, role });
      say(t("customer.mailing-list.removed", { address }));
      return role === "owner" ? owners.reload : members.reload;
    },
  });
}

const settings = area(async () => {
  const found = (await uapi("PanelKeelLists/list_lists")).find((l) => l.list === list);
  if (!found?.settings) throw new Error(t("customer.mailing-list.missing"));
  const s = found.settings;
  return section(
    t("customer.mailing-list.settings"),
    {},
    form({
      fields: [
        { name: "title", label: t("customer.mailing-lists.title"), value: s.title, most: 100, required: true },
        { name: "description", label: t("customer.mailing-list.description"), value: s.description, most: 250 },
        { name: "subject_prefix", label: t("customer.mailing-list.prefix"), value: s.subject_prefix, most: 60, hint: t("customer.mailing-list.prefixhint") },
        { name: "members_posts", label: t("customer.mailing-list.memberspost"), kind: "select", options: POSTS, value: s.members_posts },
        { name: "others_posts", label: t("customer.mailing-list.otherspost"), kind: "select", options: POSTS, value: s.others_posts, hint: t("customer.mailing-list.othershint") },
        { name: "joins", label: t("customer.mailing-list.joins"), kind: "select", options: JOINS, value: s.joins },
        { name: "largest_post", label: t("customer.mailing-list.largest"), kind: "number", min: 1, max: 51200, required: true, value: s.largest_post },
        { name: "reply_to_list", label: t("customer.mailing-list.replies"), kind: "checkbox", value: s.reply_to_list },
        { name: "welcome", label: t("customer.mailing-list.greets"), kind: "checkbox", value: s.welcome },
        { name: "advertised", label: t("customer.mailing-list.advertised"), kind: "checkbox", value: s.advertised },
      ],
      submit: t("customer.mailing-list.save"),
      run: async (v) => {
        // An empty value would be left out, and a space means the same here.
        const flags = { reply_to_list: Number(v.reply_to_list), welcome: Number(v.welcome), advertised: Number(v.advertised) };
        await call("change_list", { ...v, ...flags, description: v.description || " ", subject_prefix: v.subject_prefix || " " });
        say(t("customer.mailing-list.saved"));
        await settings.reload();
      },
    }),
    !mailbox && el("div", { class: "row" }, button(t("customer.mailing-list.password"), newPassword)),
    !mailbox && el("p", { class: "hint" }, t("customer.mailing-list.passwordhint")),
  );
});

function newPassword() {
  ask({
    title: t("customer.mailing-list.password"),
    text: t("customer.mailing-list.passwordtext"),
    fields: [{ name: "password", label: t("kit.newpassword"), kind: "newpassword", required: true }],
    submit: t("customer.mailing-list.save"),
    run: async ({ password }) => {
      await uapi("Email/passwd_list", { list, password });
      say(t("customer.mailing-list.saved"));
    },
  });
}

const owners = area(async () => {
  const found = await call("list_members", { role: "owner", count: PAGE });
  return section(
    t("customer.mailing-list.owners"),
    { about: t("customer.mailing-list.ownersabout") },
    table(
      {
        name: t("customer.mailing-list.owners"),
        rows: found.members,
        create: button(t("customer.mailing-list.addowner"), addOwner),
        columns: [{ name: t("email.address"), value: (m) => m.address, show: (m) => code(m.address), wide: true }],
        actions: (m) => [button(t("customer.mailing-list.remove"), () => removePerson(m.address, "owner"), { about: m.address, kind: "danger" })],
      },
      views.owners,
    ),
  );
});

function addOwner() {
  ask({
    title: t("customer.mailing-list.addowner"),
    fields: [{ name: "address", label: t("email.address"), kind: "email", required: true }],
    submit: t("customer.mailing-list.addowner"),
    run: async ({ address }) => {
      const { refused } = await call("add_members", { address, role: "owner" });
      if (refused.length > 0) throw new Error(refused[0].reason);
      say(t("customer.mailing-list.owneradded", { address }));
      return owners.reload;
    },
  });
}

/** Mailboxes that manage this list in webmail. Only the account decides about that. */
const delegates = !mailbox && area(async () => {
  const [{ delegates: names }, boxes] = await Promise.all([
    uapi("Email/get_mailman_delegates", { list }),
    // Somebody who manages lists may not see the mailboxes.
    may("popaccts") ? uapi("Email/list_pops", { skip_main: 1 }) : null,
  ]);
  const free = boxes?.map((b) => b.email).filter((b) => !names.includes(b));
  const add = () => (free?.length !== 0) && button(t("customer.mailing-list.adddelegate"), () => addDelegate(free), { kind: "" });
  return section(
    t("customer.mailing-list.delegates"),
    { about: t("customer.mailing-list.delegatesabout") },
    table(
      {
        name: t("customer.mailing-list.delegates"),
        rows: names.map((address) => ({ address })),
        empty: empty(t("customer.mailing-list.nodelegates"), add()),
        create: add(),
        columns: [{ name: t("email.address"), value: (d) => d.address, show: (d) => code(d.address), wide: true }],
        actions: (d) => [button(t("customer.mailing-list.remove"), () => removeDelegate(d.address), { about: d.address, kind: "danger" })],
      },
      views.delegates,
    ),
  );
});

function addDelegate(free) {
  const label = t("customer.mailing-list.mailbox");
  ask({
    title: t("customer.mailing-list.adddelegate"),
    fields: [free ? { name: "address", label, kind: "select", options: free } : { name: "address", label, kind: "email", required: true }],
    submit: t("customer.mailing-list.adddelegate"),
    run: async ({ address }) => {
      await uapi("Email/add_mailman_delegates", { list, delegates: address });
      say(t("customer.mailing-list.delegateadded", { address }));
      return delegates.reload;
    },
  });
}

function removeDelegate(address) {
  ask({
    title: t("customer.mailing-list.undelegatetitle", { address }),
    text: t("customer.mailing-list.undelegatetext"),
    submit: t("customer.mailing-list.remove"),
    danger: true,
    run: async () => {
      await uapi("Email/remove_mailman_delegates", { list, delegates: address });
      say(t("customer.mailing-list.undelegated", { address }));
      return delegates.reload;
    },
  });
}

show(
  el("p", { class: "back" }, link(t("customer.mailing-list.back"), screenAt("mailing-lists"))),
  el("p", {}, code(list)),
  el("p", { class: "about" }, t("customer.mailing-list.commands", { join: list.replace("@", "-join@"), leave: list.replace("@", "-leave@") })),
  waiting,
  members,
  owners,
  delegates,
  settings,
);
