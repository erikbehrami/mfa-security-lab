import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";

afterEach(() => vi.unstubAllGlobals());

describe("MFA lab application", () => {
  it("renders a normal student login without laboratory controls", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => {
      return new Response(JSON.stringify({ detail: "Missing session" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    }));

    render(<App />);
    expect(await screen.findByText("Hyr në llogari")).toBeTruthy();
    expect(screen.getByText("UniPortal")).toBeTruthy();
    expect(screen.queryByText(/Active server profile/)).toBeNull();
    expect(screen.queryByText(/Application under test/)).toBeNull();
    expect(screen.queryByLabelText("Security profile")).toBeNull();
  });
});
