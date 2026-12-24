// What a terminal shows. Programs send text with commands in between, as ECMA-48 and the VT100 family describe
// them. This keeps the screen as cells, and draws them as text. What a program sends can never become markup,
// an address or something for the clipboard, and no answer to a program repeats what a program sent.
import { el } from "./dom.js";

const HISTORY = 2000;
const PLAIN = Object.freeze({});
/** The drawing set of the VT100, from "`" to "~". */
const LINES = "◆▒␉␌␍␊°±␤␋┘┐┌└┼⎺⎻─⎼⎽├┤┴┬│≤≥π≠£·";
const WIDE = /^[\u1100-\u115f\u2e80-\u303e\u3041-\ua4cf\ua960-\ua97f\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe6f\uff00-\uff60\uffe0-\uffe6\u{1f300}-\u{1f64f}\u{1f680}-\u{1f6ff}\u{1f900}-\u{1f9ff}\u{20000}-\u{3fffd}]/u;
const JOINS = /^[\p{Mn}\p{Me}\p{Cf}]/u;

const line = (columns, look = PLAIN) => ({ text: Array(columns).fill(" "), looks: Array(columns).fill(look) });

/** A colour from the 256: 0 to 15 are the theme's. */
function colour(n) {
  if (n < 16) return n;
  if (n > 231) return `rgb(${Array(3).fill(8 + (n - 232) * 10)})`;
  const part = (v) => (v ? 55 + v * 40 : 0);
  n -= 16;
  return `rgb(${[part(Math.floor(n / 36)), part(Math.floor(n / 6) % 6), part(n % 6)]})`;
}

export class Screen {
  /** `reply(text)` gets what programs ask the terminal itself. */
  constructor(columns, rows, reply) {
    Object.assign(this, { columns, rows, reply, decoder: new TextDecoder() });
    // What scrolled away since the last drawing, and whether what is older should go.
    [this.gone, this.forgets] = [[], false];
    this.reset();
  }

  reset() {
    this.lines = Array.from({ length: this.rows }, () => line(this.columns));
    this.other = null;
    Object.assign(this, { x: 0, y: 0, look: PLAIN, top: 0, bottom: this.rows - 1, wrap: false, saved: null });
    Object.assign(this, { cursor: true, arrows: false, pastes: false, wraps: true, inserts: false, origin: false });
    Object.assign(this, { sets: ["B", "B"], set: 0, last: " ", state: "text", held: "" });
    this.tabs = new Set(Array.from({ length: 63 }, (_, i) => (i + 1) * 8));
  }

  /** Programs draw anew when the size changes, so lines are only cut or filled. */
  resize(columns, rows) {
    const fit = (lines, y, kept) => {
      for (const l of lines) {
        while (l.text.length < columns) {
          l.text.push(" ");
          l.looks.push(PLAIN);
        }
        l.text.length = l.looks.length = columns;
      }
      while (lines.length > rows) {
        // First what is below the cursor, then what is above it.
        if (y < lines.length - 1) lines.pop();
        else {
          const first = lines.shift();
          if (kept) this.gone.push(first);
          y--;
        }
      }
      while (lines.length < rows) lines.push(line(columns));
      return y;
    };
    this.y = fit(this.lines, this.y, !this.other);
    if (this.other) this.other.y = fit(this.other.lines, this.other.y, true);
    Object.assign(this, { columns, rows, top: 0, bottom: rows - 1 });
    this.move(this.x, this.y);
  }

  write(bytes) {
    for (const c of this.decoder.decode(bytes, { stream: true })) this.take(c);
  }

  take(c) {
    const code = c.codePointAt(0);
    if (this.state === "string") {
      // Titles, links and other long texts. Nothing here uses them.
      if (code === 7 || code === 0x9c) this.state = "text";
      else if (code === 27) this.state = "stringend";
      return;
    }
    if (this.state === "stringend") {
      this.state = c === "\\" ? "text" : "string";
      return;
    }
    if (code === 24 || code === 26) this.state = "text";
    else if (code === 27) [this.state, this.held] = ["escape", ""];
    else if (code < 32) this.control(code);
    else if (code === 127) return;
    else if (this.state === "text") this.put(c);
    else if (this.state === "escape") this.escape(c);
    else if (c >= "@" && c <= "~") {
      this.state = "text";
      this.command(c, this.held);
    } else if (this.held.length < 200) this.held += c;
  }

  control(code) {
    if (code === 8) this.move(this.x - 1, this.y);
    else if (code === 9) this.tab(1);
    else if (code === 13) this.move(0, this.y);
    else if (code >= 10 && code <= 12) this.feed();
    else if (code === 14 || code === 15) this.set = 15 - code;
  }

  escape(c) {
    // An intermediate character, and then the one that ends it.
    if (c >= " " && c <= "/") return void (this.held += c);
    this.state = "text";
    if (this.held === "(" || this.held === ")") this.sets[this.held === "(" ? 0 : 1] = c;
    else if (this.held === "#" && c === "8") this.lines.forEach((l) => l.text.fill("E"));
    else if (this.held) return;
    else if (c === "[") this.state = "command";
    else if ("]P_^X".includes(c)) this.state = "string";
    else if (c === "7") this.save();
    else if (c === "8") this.restore();
    else if (c === "D") this.feed();
    else if (c === "E") {
      this.x = 0;
      this.feed();
    } else if (c === "M") {
      if (this.y === this.top) this.scroll(-1);
      else this.move(this.x, this.y - 1);
    } else if (c === "H") this.tabs.add(this.x);
    else if (c === "c") this.reset();
  }

  save() {
    const { x, y, look, origin, set } = this;
    this.saved = { x, y, look, origin, set, sets: [...this.sets] };
  }

  restore() {
    Object.assign(this, this.saved ?? { x: 0, y: 0, look: PLAIN });
    if (this.saved) this.sets = [...this.saved.sets];
    this.move(this.x, this.y);
  }

  move(x, y) {
    this.x = Math.max(0, Math.min(this.columns - 1, x));
    this.y = Math.max(0, Math.min(this.rows - 1, y));
    this.wrap = false;
  }

  tab(n) {
    let { x } = this;
    for (let i = 0; i < Math.min(n, 100); i++) {
      do x++;
      while (x < this.columns - 1 && !this.tabs.has(x));
    }
    this.move(x, this.y);
  }

  put(c) {
    if (this.sets[this.set] === "0" && c >= "`" && c <= "~") c = LINES[c.charCodeAt(0) - 96];
    if (c > "\u02ff" && JOINS.test(c)) {
      const at = this.wrap ? this.x : this.x - 1;
      const { text } = this.lines[this.y];
      if (at >= 0 && text[at].length < 16) text[at] += c;
      return;
    }
    const width = c > "\u10ff" && WIDE.test(c) ? 2 : 1;
    if (this.wraps && (this.wrap || this.x + width > this.columns)) {
      this.x = 0;
      this.feed();
    }
    const at = this.lines[this.y];
    const x = Math.min(this.x, this.columns - width);
    if (this.inserts) this.shift(at, x, width);
    at.text[x] = this.last = c;
    at.looks[x] = this.look;
    // The second half of a wide character is empty.
    if (width === 2) [at.text[x + 1], at.looks[x + 1]] = ["", this.look];
    this.wrap = x + width >= this.columns;
    this.x = Math.min(x + width, this.columns - 1);
  }

  /** What is erased keeps the colour behind the text. */
  get empty() {
    return this.look.back === undefined ? PLAIN : { back: this.look.back };
  }

  /** Moves the rest of a line to the right, or with a negative number to the left. */
  shift(at, x, n) {
    for (const [all, blank] of [[at.text, " "], [at.looks, this.empty]]) {
      const count = Math.min(Math.abs(n), this.columns - x);
      if (n > 0) {
        all.splice(x, 0, ...Array(count).fill(blank));
        all.length = this.columns;
      } else {
        all.splice(x, count);
        all.push(...Array(count).fill(blank));
      }
    }
  }

  feed() {
    this.wrap = false;
    if (this.y === this.bottom) this.scroll(1);
    else if (this.y < this.rows - 1) this.y++;
  }

  scroll(n, top = this.top) {
    for (let i = 0; i < Math.min(Math.abs(n), this.rows); i++) {
      const blank = line(this.columns, this.empty);
      if (n > 0) {
        const [first] = this.lines.splice(top, 1);
        this.lines.splice(this.bottom, 0, blank);
        if (top === 0 && !this.other) this.gone.push(first);
      } else {
        this.lines.splice(this.bottom, 1);
        this.lines.splice(top, 0, blank);
      }
    }
    if (this.gone.length > HISTORY) this.gone.splice(0, this.gone.length - HISTORY);
  }

  erase(y, from, to) {
    this.lines[y].text.fill(" ", from, to);
    this.lines[y].looks.fill(this.empty, from, to);
  }

  command(c, held) {
    const own = /^[<-?]/.test(held) ? held[0] : "";
    const middle = held.match(/[ -/]+$/)?.[0] ?? "";
    const all = held.slice(own.length, held.length - middle.length).split(";").map((p) => (p === "" ? undefined : Number.parseInt(p, 10) || 0));
    if (own === "?" && (c === "h" || c === "l")) return all.forEach((n) => this.mode(n, c === "h"));
    if (own === ">" && c === "c") return this.reply("\x1b[>0;10;0c");
    if (own || middle) return middle === "!" && c === "p" ? this.reset() : undefined;
    const n = Math.max(1, Math.min(all[0] ?? 1, 10000));
    const what = all[0] ?? 0;
    const { x, y } = this;
    const base = this.origin ? this.top : 0;
    // Between the margins, a move stops at them.
    const up = y >= this.top ? this.top : 0;
    const down = y <= this.bottom ? this.bottom : this.rows - 1;
    switch (c) {
      case "A": return this.move(x, Math.max(up, y - n));
      case "B": case "e": return this.move(x, Math.min(down, y + n));
      case "C": case "a": return this.move(x + n, y);
      case "D": return this.move(x - n, y);
      case "E": return this.move(0, Math.min(down, y + n));
      case "F": return this.move(0, Math.max(up, y - n));
      case "G": case "`": return this.move(n - 1, y);
      case "d": return this.move(x, base + n - 1);
      case "H": case "f": return this.move((all[1] || 1) - 1, base + n - 1);
      case "I": return this.tab(n);
      case "J":
        if (what === 3) [this.gone, this.forgets] = [[], true];
        if (what === 0) this.erase(y, x, this.columns);
        if (what === 1) this.erase(y, 0, x + 1);
        if (what <= 2) for (let i = 0; i < this.rows; i++) if (what === 2 || (what ? i < y : i > y)) this.erase(i, 0, this.columns);
        return;
      case "K": return this.erase(y, what === 0 ? x : 0, what === 1 ? x + 1 : this.columns);
      case "L": return void (y >= this.top && y <= this.bottom && this.scroll(-n, y));
      case "M": return void (y >= this.top && y <= this.bottom && this.within(() => this.scroll(n, y)));
      case "S": return this.scroll(n);
      case "T": return this.scroll(-n);
      case "@": return this.shift(this.lines[y], x, n);
      case "P": return this.shift(this.lines[y], x, -n);
      case "X": return this.erase(y, x, Math.min(this.columns, x + n));
      case "b":
        for (let i = 0; i < Math.min(n, this.columns * this.rows); i++) this.put(this.last);
        return;
      case "Z":
        do this.x--;
        while (this.x > 0 && !this.tabs.has(this.x));
        return this.move(this.x, y);
      case "g": return void (what === 3 ? this.tabs.clear() : this.tabs.delete(x));
      case "h": case "l": return void (what === 4 && (this.inserts = c === "h"));
      case "m": return this.style(all);
      case "n":
        if (what === 5) this.reply("\x1b[0n");
        if (what === 6) this.reply(`\x1b[${y - base + 1};${x + 1}R`);
        return;
      case "c": return this.reply("\x1b[?62;22c");
      case "r": {
        const [first, last] = [(all[0] || 1) - 1, Math.min(all[1] || this.rows, this.rows) - 1];
        if (first < last) {
          [this.top, this.bottom] = [first, last];
          this.move(0, this.origin ? first : 0);
        }
        return;
      }
      case "s": return this.save();
      case "u": return this.restore();
    }
  }

  /** Lines that a program deletes are not part of what scrolled away. */
  within(work) {
    const { length } = this.gone;
    work();
    this.gone.length = Math.min(this.gone.length, length);
  }

  mode(n, on) {
    if (n === 1) this.arrows = on;
    else if (n === 6) {
      this.origin = on;
      this.move(0, on ? this.top : 0);
    } else if (n === 7) this.wraps = on;
    else if (n === 25) this.cursor = on;
    else if (n === 2004) this.pastes = on;
    else if (n === 1048) on ? this.save() : this.restore();
    else if ([47, 1047, 1049].includes(n) && on !== Boolean(this.other)) {
      if (on) {
        if (n === 1049) this.save();
        this.other = { lines: this.lines, y: this.y };
        this.lines = Array.from({ length: this.rows }, () => line(this.columns));
      } else {
        this.lines = this.other.lines;
        this.other = null;
        if (n === 1049) this.restore();
      }
      [this.top, this.bottom] = [0, this.rows - 1];
    }
  }

  style(all) {
    const look = { ...this.look };
    for (let i = 0; i < all.length; i++) {
      const n = all[i] ?? 0;
      if (n === 0) for (const k of Object.keys(look)) delete look[k];
      else if (n === 1) look.bold = true;
      else if (n === 2) look.faint = true;
      else if (n === 3) look.slanted = true;
      else if (n === 4 || n === 21) look.under = true;
      else if (n === 7) look.turned = true;
      else if (n === 8) look.secret = true;
      else if (n === 9) look.struck = true;
      else if (n === 22) look.bold = look.faint = undefined;
      else if (n === 23) look.slanted = undefined;
      else if (n === 24) look.under = undefined;
      else if (n === 27) look.turned = undefined;
      else if (n === 28) look.secret = undefined;
      else if (n === 29) look.struck = undefined;
      else if (n >= 30 && n <= 37) look.front = n - 30;
      else if (n >= 40 && n <= 47) look.back = n - 40;
      else if (n >= 90 && n <= 97) look.front = n - 82;
      else if (n >= 100 && n <= 107) look.back = n - 92;
      else if (n === 39) look.front = undefined;
      else if (n === 49) look.back = undefined;
      else if (n === 38 || n === 48) {
        const which = n === 38 ? "front" : "back";
        const part = (v) => Math.max(0, Math.min(255, v ?? 0));
        if (all[i + 1] === 5) look[which] = colour(part(all[(i += 2)]));
        else if (all[i + 1] === 2) {
          look[which] = `rgb(${[part(all[i + 2]), part(all[i + 3]), part(all[i + 4])]})`;
          i += 4;
        }
      }
    }
    this.look = Object.freeze(look);
  }
}

const same = (a, b) => a === b || ["front", "back", "bold", "faint", "slanted", "under", "turned", "secret", "struck"].every((k) => a[k] === b[k]);

function piece(text, look, cursor) {
  if (look === PLAIN && !cursor) return text;
  let { front, back } = look;
  if (look.bold && front < 8) front += 8;
  const names = ["bold", "faint", "slanted", "under", "turned", "secret", "struck"].filter((k) => look[k]);
  if (typeof front === "number") names.push(`f${front}`);
  if (typeof back === "number") names.push(`b${back}`);
  if (cursor) names.push("cursor");
  const made = el("span", { class: names.join(" ") }, text);
  if (typeof front === "string") made.style.setProperty("--front", front);
  if (typeof back === "string") made.style.setProperty("--back", back);
  return made;
}

/** One line as an element. `cursor` is the column of the cursor, or -1. */
export function draw({ text, looks }, cursor = -1) {
  const out = [];
  // Empty space at the end only makes copied text longer.
  let end = text.length;
  while (end > 0 && text[end - 1] === " " && end - 1 !== cursor && looks[end - 1].back === undefined && !looks[end - 1].turned && !looks[end - 1].under) end--;
  for (let x = 0; x < end; ) {
    const start = x;
    const wide = text[x + 1] === "" && text[x] !== "";
    if (x === cursor || wide) x += wide ? 2 : 1;
    else do x++;
    while (x < end && x !== cursor && text[x + 1] !== "" && same(looks[x], looks[start]));
    const made = piece(text.slice(start, x).join(""), looks[start], cursor >= start && cursor < x);
    out.push(wide ? el("span", { class: "wide" }, made) : made);
  }
  return el("div", {}, out);
}
