import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { MaboxLogo } from "./MaboxLogo";

describe("MaboxLogo", () => {
  it("renders inverted black-background white-mark openma icon with zero purple", () => {
    const { container } = render(<MaboxLogo size={32} variant="badge" />);
    const svg = screen.getByRole("img", { name: "mabox" });
    expect(svg).toBeInTheDocument();
    expect(svg).toHaveAttribute("viewBox", "0 0 64 64");
    const html = container.innerHTML.toLowerCase();
    expect(html).toContain("#000000");
    expect(html).toContain("#ffffff");
    expect(html).not.toContain("7c3aed");
    expect(html).not.toContain("purple");
    expect(html).not.toContain("violet");
  });
});
