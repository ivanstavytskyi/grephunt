import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";
import type { Severity } from "@/api/types";

// ARTEX-style severity pill: a soft tinted capsule with a leading status dot and
// sentence-case label (not the old mono/uppercase/ring chip). Each tone pairs a
// low-opacity fill + a readable text shade for the light theme with a solid dot.
const tones: Record<Severity, { pill: string; dot: string }> = {
  critical: { pill: "bg-rose-500/10 text-rose-700", dot: "bg-rose-500" },
  high: { pill: "bg-orange-500/10 text-orange-700", dot: "bg-orange-500" },
  medium: { pill: "bg-amber-400/15 text-amber-700", dot: "bg-amber-500" },
  low: { pill: "bg-slate-400/15 text-slate-600", dot: "bg-slate-400" },
  info: { pill: "bg-sky-500/10 text-sky-700", dot: "bg-sky-500" },
};

export function Badge({
  className,
  tone = "info",
  children,
  ...props
}: HTMLAttributes<HTMLSpanElement> & { tone?: Severity }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium capitalize leading-none",
        tones[tone].pill,
        className,
      )}
      {...props}
    >
      <span className={cn("size-1.5 shrink-0 rounded-full", tones[tone].dot)} aria-hidden="true" />
      {children}
    </span>
  );
}
