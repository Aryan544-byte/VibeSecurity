"use client";

import * as React from "react";
import { motion } from "framer-motion";
import { ChevronRight, Ellipsis } from "lucide-react";
import { cn } from "@/lib/utils";

const spring = { type: "spring", stiffness: 500, damping: 40, mass: 0.6 } as const;

export interface BreadcrumbItem {
  label: string;
  href?: string;
  to?: string;
  icon?: React.ReactNode;
  isActive?: boolean;
}

export interface BreadcrumbProps extends Omit<React.ComponentProps<"nav">, "children"> {
  items: BreadcrumbItem[];
  separator?: "chevron" | "slash" | "none";
  /** Collapse the middle into "…" when there are more items than this. */
  maxItems?: number;
  /** Your router's link, e.g. react-router-dom Link. Defaults to <a>. */
  as?: React.ElementType;
}

export function Breadcrumb({
  items,
  separator = "slash",
  maxItems = 5,
  as,
  className,
  ...props
}: BreadcrumbProps) {
  const LinkComponent = (as ?? "a") as React.ElementType;
  const uid = React.useId();
  const listRef = React.useRef<HTMLOListElement>(null);
  const [expanded, setExpanded] = React.useState(false);
  const [hover, setHover] = React.useState<number | null>(null);

  const canCollapse = items.length > maxItems;
  const tail = Math.max(1, maxItems - 2);
  const hiddenFrom = 1;
  const hiddenTo = items.length - tail;
  const collapsed = canCollapse && !expanded;

  // Move focus to first revealed crumb
  React.useEffect(() => {
    if (expanded) listRef.current?.querySelector<HTMLElement>("[data-revealed]")?.focus();
  }, [expanded]);

  const entries: (number | "more")[] = [];
  items.forEach((_, i) => {
    if (collapsed && i >= hiddenFrom && i < hiddenTo) {
      if (i === hiddenFrom) entries.push("more");
    } else entries.push(i);
  });

  const sep = separator !== "none" && (
    <span aria-hidden className="text-white/20 px-0.5 [&>svg]:size-3">
      {separator === "slash" ? <span className="text-xs font-mono select-none">/</span> : <ChevronRight />}
    </span>
  );

  const linkBase =
    "relative flex h-8 items-center gap-1.5 rounded-full px-3 text-xs font-semibold outline-none transition-colors select-none";

  return (
    <nav aria-label="Breadcrumb" className={cn("inline-flex items-center", className)} {...props}>
      <ol
        ref={listRef}
        onMouseLeave={() => setHover(null)}
        className="flex flex-wrap items-center gap-x-1 gap-y-1 text-neutral-400"
      >
        {entries.map((entry, n) => {
          const first = n === 0;

          if (entry === "more") {
            return (
              <motion.li key="more" layout="position" className="flex items-center gap-1">
                {sep}
                <button
                  type="button"
                  aria-label="Show hidden pages"
                  onClick={() => setExpanded(true)}
                  className="grid h-8 w-8 place-items-center rounded-full text-neutral-400 hover:text-white hover:bg-white/10 outline-none transition-colors cursor-pointer"
                >
                  <Ellipsis className="size-4" />
                </button>
              </motion.li>
            );
          }

          const item = items[entry];
          const target = item.to ?? item.href;
          const isActive = item.isActive;
          const revealed = expanded && canCollapse && entry >= hiddenFrom && entry < hiddenTo;

          const body = (
            <span className="relative z-10 flex items-center gap-1.5 [&>svg]:size-3.5">
              {item.icon}
              <span>{item.label}</span>
            </span>
          );

          return (
            <motion.li
              key={entry}
              layout="position"
              initial={revealed ? { opacity: 0, x: -6 } : false}
              animate={{ opacity: 1, x: 0 }}
              transition={spring}
              className="flex items-center gap-1"
            >
              {!first && sep}
              {target ? (
                <LinkComponent
                  to={target}
                  href={target}
                  data-revealed={revealed && entry === hiddenFrom ? "" : undefined}
                  onMouseEnter={() => setHover(entry)}
                  onFocus={() => setHover(entry)}
                  onBlur={() => setHover(null)}
                  className={cn(
                    linkBase,
                    isActive
                      ? "text-[#00D68F] font-bold"
                      : "text-neutral-400 hover:text-white"
                  )}
                >
                  {/* Active Indicator Pill */}
                  {isActive && (
                    <motion.span
                      layoutId={`${uid}-active`}
                      transition={spring}
                      className="absolute inset-0 rounded-full bg-[#00D68F]/15 border border-[#00D68F]/30 shadow-[0_0_12px_rgba(0,214,143,0.2)]"
                    />
                  )}

                  {/* Gliding Hover Pill (when not already active) */}
                  {!isActive && hover === entry && (
                    <motion.span
                      layoutId={`${uid}-hover`}
                      transition={spring}
                      className="absolute inset-0 rounded-full bg-white/10"
                    />
                  )}

                  {body}
                </LinkComponent>
              ) : (
                <span
                  className={cn(
                    linkBase,
                    isActive ? "text-[#00D68F] font-bold" : "text-white"
                  )}
                >
                  {isActive && (
                    <motion.span
                      layoutId={`${uid}-active`}
                      transition={spring}
                      className="absolute inset-0 rounded-full bg-[#00D68F]/15 border border-[#00D68F]/30"
                    />
                  )}
                  {body}
                </span>
              )}
            </motion.li>
          );
        })}
      </ol>
    </nav>
  );
}
