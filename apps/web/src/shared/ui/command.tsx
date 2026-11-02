import { Command as C } from "cmdk";
import { Search } from "lucide-react";
import type { ComponentProps } from "react";
import { cn } from "@/shared/lib/cn";

export function Command({ className, ...p }: ComponentProps<typeof C>) {
  return <C className={cn("flex h-full w-full flex-col overflow-hidden rounded-xl bg-surface text-foreground", className)} {...p} />;
}
export function CommandInput({ className, ...p }: ComponentProps<typeof C.Input>) {
  return (
    <div className="flex items-center gap-2 border-b border-border px-3">
      <Search className="size-4 shrink-0 text-muted-foreground" />
      <C.Input className={cn("h-12 w-full bg-transparent text-sm outline-none placeholder:text-subtle-foreground", className)} {...p} />
    </div>
  );
}
export const CommandList = ({ className, ...p }: ComponentProps<typeof C.List>) => (
  <C.List className={cn("max-h-[min(60vh,26rem)] overflow-y-auto p-1.5", className)} {...p} />
);
export const CommandEmpty = (p: ComponentProps<typeof C.Empty>) => (
  <C.Empty className="py-8 text-center text-sm text-muted-foreground" {...p} />
);
export const CommandGroup = ({ className, ...p }: ComponentProps<typeof C.Group>) => (
  <C.Group
    className={cn(
      "[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:text-muted-foreground",
      className,
    )}
    {...p}
  />
);
export const CommandItem = ({ className, ...p }: ComponentProps<typeof C.Item>) => (
  <C.Item
    className={cn(
      "flex cursor-default select-none items-center gap-2.5 rounded-md px-2.5 py-2 text-sm aria-selected:bg-surface-2 [&_svg]:size-4 [&_svg]:text-muted-foreground",
      className,
    )}
    {...p}
  />
);
