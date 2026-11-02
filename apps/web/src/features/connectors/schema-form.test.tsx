import { render, screen } from "@testing-library/react";
import { describe, expect, test, vi } from "vitest";
import { TooltipProvider } from "@/shared/ui";
import type { FieldDef } from "./queries";
import { initialValues, SchemaForm } from "./schema-form";

const fields = [
  { key: "baseUrl", label: "Base URL", type: "url", required: true, default: "https://ssc.example/api/v1" },
  { key: "token", label: "Token", type: "secret", required: true },
  { key: "ids", label: "IDs", type: "list" },
  { key: "traces", label: "Traces", type: "boolean", default: true },
] as FieldDef[];

describe("connector schema form", () => {
  test("initial values come from defaults and never include secrets", () => {
    expect(initialValues(fields)).toEqual({ baseUrl: "https://ssc.example/api/v1", ids: [], traces: true });
  });
  test("secrets render as empty password inputs with the stored hint as placeholder", () => {
    render(
      <TooltipProvider>
        <SchemaForm
          fields={fields}
          values={initialValues(fields)}
          onChange={vi.fn()}
          secrets={{}}
          onSecret={vi.fn()}
          secretState={{ token: { set: true, hint: "••••9876" } }}
        />
      </TooltipProvider>,
    );
    const token = screen.getByLabelText(/Token/) as HTMLInputElement;
    expect(token.type).toBe("password");
    expect(token.value).toBe("");
    expect(token.placeholder).toContain("••••9876");
  });
});
