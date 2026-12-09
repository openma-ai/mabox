import { useEffect, useRef } from "react";

export interface ChordBinding {
  prefix: string;
  key: string;
  handler: () => void;
  label: string;
}

const CHORD_TIMEOUT_MS = 850;

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

export function useChordKeybinding(bindings: ChordBinding[]) {
  const armedPrefixRef = useRef<string | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    const clear = () => {
      armedPrefixRef.current = null;
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) {
        clear();
        return;
      }
      if (isEditableTarget(event.target)) return;
      const key = event.key.toLowerCase();

      if (armedPrefixRef.current) {
        const prefix = armedPrefixRef.current;
        clear();
        const match = bindings.find(
          (b) => b.prefix.toLowerCase() === prefix && b.key.toLowerCase() === key,
        );
        if (match) {
          event.preventDefault();
          match.handler();
        }
        return;
      }

      const startsChord = bindings.some((b) => b.prefix.toLowerCase() === key);
      if (startsChord) {
        armedPrefixRef.current = key;
        timerRef.current = window.setTimeout(clear, CHORD_TIMEOUT_MS);
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      clear();
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [bindings]);
}
