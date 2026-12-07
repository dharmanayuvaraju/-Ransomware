import React from "react";
import * as RadixTooltip from "@radix-ui/react-tooltip";
import { CopyButton } from "./Button";
import { formatAbsoluteTime, formatRelativeTime, truncatePathMiddle } from "../utils/format";

export function TooltipProvider({ children }: { children: React.ReactNode }) {
  return <RadixTooltip.Provider delayDuration={250}>{children}</RadixTooltip.Provider>;
}

export function Tooltip({
  content,
  children,
}: {
  content: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <RadixTooltip.Root>
      <RadixTooltip.Trigger asChild>{children}</RadixTooltip.Trigger>
      <RadixTooltip.Portal>
        <RadixTooltip.Content className="snl-tooltip" sideOffset={6}>
          {content}
          <RadixTooltip.Arrow width={8} height={4} fill="#1F242C" />
        </RadixTooltip.Content>
      </RadixTooltip.Portal>
    </RadixTooltip.Root>
  );
}

export function RelativeTime({
  value,
  className = "",
}: {
  value: string | null | undefined;
  className?: string;
}) {
  const rel = formatRelativeTime(value);
  const abs = formatAbsoluteTime(value);
  return (
    <Tooltip content={<span className="mono">{abs}</span>}>
      <time dateTime={value || undefined} className={`tabular ${className}`.trim()}>
        {rel}
      </time>
    </Tooltip>
  );
}

export function TruncatedPath({
  path,
  maxLength = 42,
  withCopy = true,
}: {
  path: string;
  maxLength?: number;
  withCopy?: boolean;
}) {
  const display = truncatePathMiddle(path, maxLength);
  return (
    <span className="snl-path-cell">
      <Tooltip content={<span className="mono">{path}</span>}>
        <span className="snl-path-text">{display}</span>
      </Tooltip>
      {withCopy && <CopyButton value={path} label={`Copy path ${path}`} />}
    </span>
  );
}
