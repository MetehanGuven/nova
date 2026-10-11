/**
 * DOM construction helpers.
 *
 * Every node is built with `createElement` and filled with `textContent`.
 * `innerHTML`, `insertAdjacentHTML`, `document.write`, `eval` and dynamic
 * `<script>` creation appear nowhere in this application: untrusted text --
 * operator input, and later engine output -- is only ever assigned as text, so
 * it cannot become markup. A test enforces this across the whole frontend.
 */
import type { Severity } from "../types.js";

export function clear(node: Element): void {
  while (node.firstChild !== null) {
    node.removeChild(node.firstChild);
  }
}

export interface ElementOptions {
  readonly className?: string;
  readonly text?: string;
  readonly id?: string;
  readonly attrs?: Readonly<Record<string, string>>;
}

export function decodeHtmlEntities(str: string): string {
  if (!str || (!str.includes("&") && !str.includes("&#"))) {
    return str;
  }
  return str.replace(/&#x([0-9a-fA-F]+);|&#([0-9]+);|&([a-zA-Z]+);/g, (match, hex, dec, named) => {
    if (hex) {
      const code = parseInt(hex, 16);
      return !isNaN(code) ? String.fromCodePoint(code) : match;
    }
    if (dec) {
      const code = parseInt(dec, 10);
      return !isNaN(code) ? String.fromCodePoint(code) : match;
    }
    if (named) {
      const entities: Record<string, string> = {
        amp: "&",
        lt: "<",
        gt: ">",
        quot: '"',
        apos: "'",
        nbsp: "\u00A0",
        middot: "·",
        bull: "•",
        mdash: "—",
        ndash: "–",
      };
      return entities[named] ?? match;
    }
    return match;
  });
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  options: ElementOptions = {},
  children: readonly Node[] = [],
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (options.className !== undefined) {
    node.className = options.className;
  }
  if (options.id !== undefined) {
    node.id = options.id;
  }
  if (options.text !== undefined) {
    const text = decodeHtmlEntities(options.text);
    options = { ...options, text }; // decoding must not discard option values/ARIA attributes
    if (options.text !== undefined) {
      node.textContent = options.text; // never innerHTML
    }
  }
  if (options.attrs !== undefined) {
    for (const [name, value] of Object.entries(options.attrs)) {
      node.setAttribute(name, value);
    }
  }
  for (const child of children) {
    node.appendChild(child);
  }
  return node;
}

/** A section heading plus its body, the standard panel wrapper. */
export function panel(title: string, subtitle: string | null, body: Node): HTMLElement {
  const head = el("div", { className: "panel-head" }, [
    el("h3", { className: "panel-title", text: title }),
  ]);
  if (subtitle !== null) {
    head.appendChild(el("span", { className: "panel-sub", text: subtitle }));
  }
  return el("section", { className: "panel" }, [head, body]);
}

/** The honest "there is nothing here" block. Never a placeholder row. */
export function emptyState(title: string, detail: string): HTMLElement {
  return el("div", { className: "empty", attrs: { role: "note" } }, [
    el("p", { className: "empty-title", text: title }),
    el("p", { className: "empty-detail", text: detail }),
  ]);
}

export function badge(label: string, severity: Severity): HTMLElement {
  return el("span", {
    className: `badge badge-${severity}`,
    text: label,
    attrs: { "data-severity": severity },
  });
}

/** A label/value row. `value` is rendered as text, never as markup. */
export function fact(label: string, value: string): HTMLElement {
  return el("div", { className: "fact" }, [
    el("span", { className: "fact-label", text: label }),
    el("span", { className: "fact-value", text: value }),
  ]);
}

/** A table shell with a real <thead>; rows are appended by the caller. */
export function table(columns: readonly string[]): {
  readonly root: HTMLElement; readonly body: HTMLTableSectionElement;
} {
  const headRow = el("tr", {}, columns.map((c) => el("th", { text: c, attrs: { scope: "col" } })));
  const body = document.createElement("tbody");
  const root = el("div", { className: "table-wrap" }, [
    el("table", { className: "grid" }, [el("thead", {}, [headRow]), body]),
  ]);
  return { root, body };
}

const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * Local, hand-written SVG glyphs. No icon dependency and no downloaded asset:
 * these are path strings in this file.
 */
const ICON_PATHS: Readonly<Record<string, readonly string[]>> = {
  new: ["M8 3.5v9", "M3.5 8h9"],
  research: ["M8 2.6a5.4 5.4 0 1 0 0 10.8 5.4 5.4 0 0 0 0-10.8z", "M8 6.2v3.6", "M6.2 8h3.6"],
  activity: ["M1.8 8h3l1.7-4.2L9.2 12l1.5-4h2.9"],
  findings: ["M8 2.2 3.4 4v3.7c0 2.7 1.9 5 4.6 6.1 2.7-1.1 4.6-3.4 4.6-6.1V4L8 2.2z", "M5.9 7.9 7.4 9.4l2.9-2.9"],
  settings: ["M2.6 4.6h10.8", "M2.6 8h10.8", "M2.6 11.4h10.8", "M6 4.6v0", "M10.4 8v0", "M5.2 11.4v0"],
  warning: ["M8 2.4 1.8 13.2h12.4L8 2.4z", "M8 6.4v3.2", "M8 11.3v0"],
};

export function icon(name: keyof typeof ICON_PATHS): SVGElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  for (const d of ICON_PATHS[name] ?? []) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    svg.appendChild(path);
  }
  return svg;
}
