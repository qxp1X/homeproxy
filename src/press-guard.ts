interface Press {
  /** Pointer id, or the key. */
  input: number | string;
  control: HTMLElement;
  target: string;
  intent: string;
  released: boolean;
}

export interface PressActions {
  selector: string;
  /** Stable identity of what the control acts on. Its element may be replaced at any time. */
  target: (control: HTMLElement) => string;
  /** The action that the control currently offers for that target. */
  intent: (target: string) => string;
  run: (target: string, intent: string) => unknown;
  /** Nothing was sent because the press was interrupted or no longer matches the control. */
  outdated: () => void;
  accepted?: () => void;
}

type Listener = (type: string, listener: (event: Event) => void, capture: boolean) => void;

/**
 * Buttons act on release, and a refresh can change or replace them in the meantime.
 * A click counts only when it reaches the same target with the same meaning as its own press.
 * Only presses that start on a control are followed, and only the newest one. A press whose
 * release never arrives, for example behind a native menu, is replaced by the next one.
 */
export function guardPresses(root: HTMLElement, actions: PressActions, listen: Listener = window.addEventListener.bind(window)): void {
  let press: Press | null = null;
  // The key whose event the browser is handling right now. Its click arrives within that event.
  let activeKey: string | null = null;
  const controlOf = (event: Event) => (event.target as Element | null)?.closest<HTMLElement>(actions.selector) ?? null;

  const begin = (input: number | string, event: Event) => {
    const control = controlOf(event);
    if (!control) return;
    const target = actions.target(control);
    press = { input, control, target, intent: actions.intent(target), released: false };
  };
  const end = (input: number | string, delay: number) => {
    const ended = press;
    if (ended?.input !== input) return;
    ended.released = true;
    // The click follows its release at once, but a touch can deliver it later.
    setTimeout(() => {
      if (press !== ended) return;
      press = null;
      // Browsers drop the click when the pressed button was replaced.
      if (!ended.control.isConnected || actions.intent(ended.target) !== ended.intent) actions.outdated();
    }, delay);
  };

  for (const type of ["keydown", "keypress", "keyup"]) listen(type, (event) => {
    const { key, repeat } = event as KeyboardEvent;
    if (key !== " " && key !== "Enter") return;
    activeKey = key;
    setTimeout(() => { activeKey = null; }, 0);
    if (type === "keydown" && !repeat) begin(key, event);
    if (type === "keyup") end(key, 50);
  }, true);
  // The main button also changes during a move, when another button is held or a menu took the last release.
  for (const type of ["pointerdown", "pointermove", "pointerup"]) listen(type, (event) => {
    const { button, buttons, pointerId, pointerType } = event as PointerEvent;
    if (button !== 0) return;
    if (buttons & 1) begin(pointerId, event);
    else end(pointerId, pointerType === "mouse" ? 50 : 700);
  }, true);
  // Scrolling took over the touch, so no click follows.
  listen("pointercancel", (event) => { if (press?.input === (event as PointerEvent).pointerId) press = null; }, true);
  // WebKitGTK still clicks when a key is released after the focus or the window came back.
  listen("blur", (event) => { if (event.target === event.currentTarget || event.target === press?.control) press = null; }, true);

  root.addEventListener("click", (event) => {
    const control = controlOf(event) as HTMLButtonElement | null;
    if (!control) return;
    const current = press;
    press = null;
    if (control.disabled || control.hidden) return;
    const target = actions.target(control);
    const intent = actions.intent(target);
    // Pointer clicks count from 1. Keyboard, assistive technology and click() report 0.
    const byPointer = event.detail > 0;
    // Assistive technology activates a control without pressing it. There is no earlier
    // meaning to protect, so it gets the action the control offers right now.
    if (byPointer || activeKey !== null) {
      const own = byPointer ? current?.released : current?.input === activeKey;
      if (!own || current?.target !== target || current.intent !== intent) { actions.outdated(); return; }
    }
    actions.accepted?.();
    return actions.run(target, intent);
  });
}

/** Browsers click again for every repeat of a held Enter. One press must stay one command. */
export function ignoreHeldEnter(listen: (type: "keydown", listener: (event: KeyboardEvent) => void, capture: boolean) => void): void {
  listen("keydown", (event) => {
    if (event.repeat && event.key === "Enter" && (event.target as Element | null)?.closest("button")) event.preventDefault();
  }, true);
}
