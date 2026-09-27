/**
 * Modal confirmation for destructive controls.
 *
 * Built on the native `<dialog>` element and `showModal()`, so focus trapping,
 * the Escape key, inertness of the page behind it and the `aria-modal`
 * semantics come from the platform rather than from hand-rolled key handling.
 * The dialog resolves `false` on every path except an explicit click on the
 * destructive button -- dismissing by Escape or backdrop never confirms.
 */
import { el, icon } from "./dom.js";

export interface ConfirmOptions {
  readonly title: string;
  readonly body: readonly string[];
  readonly confirmLabel: string;
  readonly cancelLabel: string;
}

export function confirmDangerous(options: ConfirmOptions): Promise<boolean> {
  const dialog = el("dialog", {
    className: "dialog",
    attrs: { "aria-labelledby": "dialog-title", "aria-describedby": "dialog-body" },
  });

  const paragraphs = options.body.map((line) => el("p", { text: line }));
  const cancel = el("button", {
    className: "btn btn-quiet",
    text: options.cancelLabel,
    attrs: { type: "button" },
  });
  const confirm = el("button", {
    className: "btn btn-danger",
    text: options.confirmLabel,
    attrs: { type: "button" },
  });

  dialog.appendChild(el("div", { className: "dialog-head" }, [
    icon("warning"),
    el("h2", { id: "dialog-title", className: "dialog-title", text: options.title }),
  ]));
  dialog.appendChild(el("div", { id: "dialog-body", className: "dialog-body" }, paragraphs));
  dialog.appendChild(el("div", { className: "dialog-actions" }, [cancel, confirm]));

  document.body.appendChild(dialog);

  return new Promise<boolean>((resolve) => {
    let answer = false;

    const close = (value: boolean): void => {
      answer = value;
      dialog.close();
    };

    cancel.addEventListener("click", () => close(false));
    confirm.addEventListener("click", () => close(true));
    // A click on the backdrop lands on the dialog element itself.
    dialog.addEventListener("click", (event: MouseEvent) => {
      if (event.target === dialog) {
        close(false);
      }
    });
    dialog.addEventListener("close", () => {
      dialog.remove();
      resolve(answer);
    });

    dialog.showModal();
    cancel.focus();            // the safe control holds focus, not the danger
  });
}
