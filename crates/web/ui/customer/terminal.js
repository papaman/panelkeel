import { button, el, note, t } from "../kit/dom.js";
import { base, uapi, whenSignedOut } from "../kit/api.js";
import { area, empty, show } from "../kit/screen.js";
import { draw, Screen } from "../kit/vt.js";

const AGREED = "panelkeel_terminal_warning";
const KEPT_LINES = 2000;
/** The server takes messages of up to 64 KB. */
const PIECE = 16 * 1024;
const [TYPED, RESIZED, DRAWN] = [0, 1, 2];

const start = area(async () => {
  const [shell, agreed] = await Promise.all([uapi("SSH/get_shell"), uapi("Personalization/get", { names: AGREED })]);
  if (!shell.has_terminal_access) return empty(t("customer.terminal.noshell"));
  return agreed.personalization?.[AGREED]?.value === "1" ? terminal() : warning();
});

function warning() {
  const go = async () => {
    await uapi("Personalization/set", { personalization: JSON.stringify({ [AGREED]: "1" }) });
    start.replaceChildren(terminal());
    start.querySelector("textarea").focus();
  };
  return note("warn", el("h2", {}, t("customer.terminal.careful")), el("p", {}, t("customer.terminal.warning")),
    button(t("customer.terminal.understood"), go, { kind: "main" }));
}

/** What a key sends. Nothing for those that the browser turns into text, or keeps for itself. */
function meaning(e, screen) {
  if (e.metaKey || e.getModifierState("AltGraph")) return null;
  const change = 1 + e.shiftKey + 2 * e.altKey + 4 * e.ctrlKey;
  const alt = e.altKey ? "\x1b" : "";
  const arrow = { ArrowUp: "A", ArrowDown: "B", ArrowRight: "C", ArrowLeft: "D", Home: "H", End: "F" }[e.key];
  if (arrow) return change > 1 ? `\x1b[1;${change}${arrow}` : `\x1b${screen.arrows ? "O" : "["}${arrow}`;
  const numbered = { Insert: 2, Delete: 3, PageUp: 5, PageDown: 6, F5: 15, F6: 17, F7: 18, F8: 19, F9: 20, F10: 21, F11: 23, F12: 24 }[e.key];
  if (numbered) return `\x1b[${numbered}${change > 1 ? `;${change}` : ""}~`;
  const first = { F1: "P", F2: "Q", F3: "R", F4: "S" }[e.key];
  if (first) return change > 1 ? `\x1b[1;${change}${first}` : `\x1bO${first}`;
  if (e.key === "Enter") return `${alt}\r`;
  if (e.key === "Escape") return `${alt}\x1b`;
  if (e.key === "Tab") return e.shiftKey ? "\x1b[Z" : "\t";
  if (e.key === "Backspace") return `${alt}${e.ctrlKey ? "\b" : "\x7f"}`;
  if (e.key.length !== 1) return null;
  if (e.ctrlKey && !e.shiftKey) {
    const code = e.key.toUpperCase().charCodeAt(0);
    if (code >= 64 && code < 96) return alt + String.fromCharCode(code - 64);
    return { " ": "\0", 2: "\0", "/": "\x1f" }[e.key] ?? null;
  }
  return e.altKey && !e.ctrlKey ? `\x1b${e.key}` : null;
}

function terminal() {
  const past = el("div", {});
  const now = el("div", {});
  const probe = el("span", { class: "probe", "aria-hidden": "true" }, "0".repeat(20));
  const input = el("textarea", {
    "aria-label": t("customer.terminal.input"), autocapitalize: "none", autocomplete: "off", autocorrect: "off", spellcheck: "false", rows: "1",
  });
  // For screen readers: new lines, once the output pauses.
  const spoken = el("div", { class: "hidden", role: "log" });
  const paper = el("div", { class: "paper", "aria-hidden": "true" }, past, now);
  const box = el("div", { class: "terminal" }, probe, paper, input);
  const state = el("div", { class: "row", role: "status" });
  const encoder = new TextEncoder();
  let socket, screen, waiting, drawn, saying;
  let size = {};

  const send = (kind, bytes) => {
    if (socket?.readyState !== WebSocket.OPEN) return;
    const all = new Uint8Array(bytes.length + 1);
    all[0] = kind;
    all.set(bytes, 1);
    socket.send(all);
  };
  const type = (text) => {
    const bytes = encoder.encode(text);
    for (let i = 0; i < bytes.length; i += PIECE) send(TYPED, bytes.subarray(i, i + PIECE));
  };
  const number = (n, bytes) => Array.from({ length: bytes }, (_, i) => (n >>> (8 * (bytes - 1 - i))) & 255);

  function measure() {
    const { width, height } = probe.getBoundingClientRect();
    if (!width) return size;
    const columns = Math.max(20, Math.min(500, Math.floor(paper.clientWidth / (width / 20))));
    return { columns, rows: Math.max(5, Math.min(300, Math.floor(box.clientHeight / height))) };
  }

  function redraw() {
    waiting = undefined;
    // Somebody who reads what is above stays there.
    const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 20;
    if (screen.forgets) past.replaceChildren();
    screen.forgets = false;
    past.append(...screen.gone.splice(0).map((l) => draw(l)));
    while (past.childElementCount > KEPT_LINES) past.firstElementChild.remove();
    now.replaceChildren(...screen.lines.map((l, y) => draw(l, screen.cursor && y === screen.y ? screen.x : -1)));
    if (atEnd) box.scrollTop = box.scrollHeight;
    if (drawn) send(DRAWN, number(drawn, 4));
    drawn = 0;
    clearTimeout(saying);
    saying = setTimeout(speak, 400);
  }
  const later = () => (waiting ??= requestAnimationFrame(redraw));

  let before = [];
  function speak() {
    const lines = screen.lines.map((l) => l.text.join("").trimEnd()).filter(Boolean);
    const fresh = lines.filter((l) => !before.includes(l)).slice(-20).join("\n").slice(-1000);
    before = lines;
    if (fresh) spoken.replaceChildren(el("p", {}, fresh));
  }

  function connect() {
    size = measure();
    screen = new Screen(size.columns, size.rows, type);
    [drawn, before] = [0, []];
    past.replaceChildren();
    state.replaceChildren(el("span", {}, t("customer.terminal.connecting")));
    box.classList.remove("over");
    const mine = new WebSocket(`wss://${location.host}${base}/terminal/socket?${new URLSearchParams(size)}`);
    mine.binaryType = "arraybuffer";
    socket = mine;
    let last;
    mine.addEventListener("message", ({ data }) => {
      if (typeof data === "string") return void (last = JSON.parse(data));
      if (!state.dataset.open) {
        state.dataset.open = "1";
        state.replaceChildren(el("span", { class: "hint" }, t("customer.terminal.leave")));
      }
      screen.write(new Uint8Array(data));
      drawn += data.byteLength;
      later();
    });
    mine.addEventListener("close", () => {
      if (socket !== mine) return;
      delete state.dataset.open;
      box.classList.add("over");
      const why = { ended: t("customer.terminal.ended"), closed: t("customer.terminal.closed"), refused: last?.text }[last?.ended];
      const again = button(t("customer.terminal.reconnect"), () => {
        connect();
        input.focus();
      }, { kind: "main" });
      state.replaceChildren(el("span", {}, why ?? t("customer.terminal.lost")), again);
    });
    later();
  }

  input.addEventListener("keydown", (e) => {
    if (e.isComposing) return;
    // The Tab key belongs to the shell, so another one must lead out of here.
    if (e.ctrlKey && e.shiftKey && e.key === "ArrowDown") {
      e.preventDefault();
      return leave.focus();
    }
    const text = meaning(e, screen);
    if (text === null) return;
    e.preventDefault();
    type(text);
    box.scrollTop = box.scrollHeight;
  });
  const typed = () => {
    type(input.value.replace(/\r?\n/g, "\r"));
    input.value = "";
  };
  input.addEventListener("input", (e) => e.isComposing || typed());
  input.addEventListener("compositionend", typed);
  input.addEventListener("paste", (e) => {
    e.preventDefault();
    // Without the other control characters, one of which could end the frame around the text and run it.
    const text = e.clipboardData.getData("text").replace(/\r?\n/g, "\r").replace(/[\0-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, "");
    type(screen.pastes ? `\x1b[200~${text}\x1b[201~` : text);
  });
  box.addEventListener("click", () => getSelection().isCollapsed && input.focus({ preventScroll: true }));
  box.addEventListener("wheel", (e) => {
    // Programs that fill the whole window have no past to look at.
    if (!screen.other) return;
    e.preventDefault();
    type(`\x1b${screen.arrows ? "O" : "["}${e.deltaY < 0 ? "A" : "B"}`.repeat(3));
  }, { passive: false });
  new ResizeObserver(() => {
    const wanted = measure();
    if (!screen || (wanted.columns === size.columns && wanted.rows === size.rows)) return;
    size = wanted;
    screen.resize(size.columns, size.rows);
    send(RESIZED, [...number(size.columns, 2), ...number(size.rows, 2)]);
    later();
  }).observe(box);
  whenSignedOut(() => socket?.close());

  const leave = button(t("customer.terminal.larger"), () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else frame.requestFullscreen().then(() => input.focus(), () => {});
  });
  const frame = el("section", { class: "terminal-frame", "aria-label": t("customer.terminal.name") }, box, spoken, el("div", { class: "row head" }, state, leave));
  requestAnimationFrame(connect);
  return frame;
}

show(start);
