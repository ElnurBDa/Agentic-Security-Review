import type { TranscriptStep } from "./types.ts";

/** Append-only transcript — what the old ad-hoc `transcript` object becomes. */
export class TranscriptBuilder {
  private steps: TranscriptStep[] = [];
  private _notes: { label: string; data: unknown }[] = [];
  private seq = 0;
  add(step: Omit<TranscriptStep, "seq">): TranscriptStep {
    const s: TranscriptStep = { seq: this.seq++, ...step };
    this.steps.push(s);
    return s;
  }
  note(label: string, data: unknown) { this._notes.push({ label, data }); }
  all(): TranscriptStep[] { return this.steps; }
  toJSON() { return { steps: this.steps, notes: this._notes }; }
}
