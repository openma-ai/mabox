import type { MouseEvent as ReactMouseEvent } from "react";

const NATIVE_MOUSEDOWN_SELECTOR = [
  "input",
  "textarea",
  "select",
  "[contenteditable]:not([contenteditable='false'])",
  "[role='dialog']",
  "[role='alertdialog']",
  "[data-console-chrome-native]",
].join(", ");

export function guardConsoleChromeMouseDown(event: ReactMouseEvent<Element>) {
  if (event.button !== 0) return;
  const target = event.target;
  if (target instanceof Element && target.closest(NATIVE_MOUSEDOWN_SELECTOR)) {
    return;
  }
  event.preventDefault();
  const selection = window.getSelection();
  if (selection && !selection.isCollapsed) selection.removeAllRanges();
}
