import { render, screen } from "@testing-library/react";
import { describe, expect, test } from "vitest";
import { TooltipProvider } from "@/shared/ui";
import { OutcomeBadge, SeverityBadge } from "./index";

const wrap = (ui: React.ReactNode) => render(<TooltipProvider>{ui}</TooltipProvider>);

describe("domain badges — never colour alone", () => {
  test("outcome shows label, confidence and who decided", () => {
    wrap(<OutcomeBadge outcome="refuted_fp" confidence={0.93} by="ai" />);
    expect(screen.getByText("False positive")).toBeInTheDocument();
    expect(screen.getByText("93%")).toBeInTheDocument();
    expect(screen.getByText(/AI/)).toBeInTheDocument();
  });
  test("missing outcome renders a dash", () => {
    wrap(<OutcomeBadge outcome={null} />);
    expect(screen.getByText("—")).toBeInTheDocument();
  });
  test("compact severity keeps an accessible name", () => {
    wrap(<SeverityBadge severity="critical" compact />);
    expect(screen.getByText("Critical")).toHaveClass("sr-only");
  });
});
