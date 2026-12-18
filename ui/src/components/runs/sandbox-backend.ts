/**
 * The sandbox backend of a run (ADR-0068 f): where its fixture targets ran and how well they
 * were isolated. Loopback is always labelled "no VM isolation".
 */
import type { ApiSchema } from "@/data/api-client/api-client";

/** A sandbox backend, as the API names it. */
export type SandboxBackend = ApiSchema<"SandboxBackend">;

const backendNames: Record<SandboxBackend, string> = {
  firecracker: "Firecracker",
  gvisor: "gVisor",
  loopback: "Loopback",
};

const isolationNotes: Record<SandboxBackend, string> = {
  firecracker: "microVM isolation",
  gvisor: "user-space kernel isolation",
  loopback: "no VM isolation",
};

/** The backend and its isolation, such as `Loopback — no VM isolation`. */
export function backendText(backend: SandboxBackend): string {
  return `${backendNames[backend]} — ${isolationNotes[backend]}`;
}

/** The label of a run's backend, such as `Backend: Loopback — no VM isolation`. */
export function backendLabel(backend: SandboxBackend): string {
  return `Backend: ${backendText(backend)}`;
}
