import { backendLabel, backendText } from "./sandbox-backend";

describe("sandbox backend labels", () => {
  it("name_every_backend_with_its_isolation", () => {
    expect(backendLabel("loopback")).toBe("Backend: Loopback — no VM isolation");
    expect(backendText("firecracker")).toBe("Firecracker — microVM isolation");
    expect(backendText("gvisor")).toBe("gVisor — user-space kernel isolation");
  });
});
