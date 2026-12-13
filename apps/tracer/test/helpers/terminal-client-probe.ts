/**
 * Builds partial `TerminalClient`s for unit tests, with the constructor-built state that every client has.
 *
 * The real client opens a renderer, a font and DOM listeners in its private constructor, so unit tests skip it with
 * `Object.create(TerminalClient.prototype)` and set the few fields the method under test reads. That skips the
 * constructor's DOM-free objects too, and a method that later starts reading one of them throws on every hand-built
 * probe at once (#959: `finishExit` reached `synchronizedOutput.holdsPaint`, added in #206, and three exit tests went
 * red unnoticed for two months).
 *
 * This factory is the one place that knows those objects. Rule for terminal.ts changes: when the constructor (or a
 * field initializer) gains an object that a prototype method dereferences without a guard, and that object needs no
 * DOM, add a real instance of it to {@link constructorState} here. Probes then keep working without each test learning
 * about the new field.
 */
import { Osc52Scanner } from "../../src/osc52";
import { SynchronizedOutput, type SynchronizedOutputScheduler } from "../../src/synchronized-output";
import { TerminalClient } from "../../src/terminal";

/** Timers and frames that never fire: a probe has no renderer, so a paint hold must not schedule a real frame. */
const inertScheduler: SynchronizedOutputScheduler = {
  setTimeout: () => 0,
  clearTimeout: () => {},
  requestAnimationFrame: () => 0,
  cancelAnimationFrame: () => {},
};

/**
 * Fresh copies of the constructor's DOM-free objects, as the real constructor builds them. Real classes, not stubs,
 * so a probe takes the same branches a live client does (for example `holdsPaint` is false until output turns the
 * mode on). The release callbacks do nothing: they would wake a renderer the probe does not have.
 */
function constructorState(): Record<string, unknown> {
  return {
    synchronizedOutput: new SynchronizedOutput(() => {}, () => {}, undefined, inertScheduler),
    clipboardWrites: new Osc52Scanner(),
  };
}

/**
 * Returns a `TerminalClient` without its renderer: the constructor-built state from {@link constructorState}, then
 * `fields` on top (a test's own value wins, so a test may still pass a fake). Cast the result to the test's own probe
 * interface naming the private members it touches.
 */
export function terminalClientProbe<T>(fields: Record<string, unknown>): T {
  return Object.assign(Object.create(TerminalClient.prototype), constructorState(), fields) as T;
}
