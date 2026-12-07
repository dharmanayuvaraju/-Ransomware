import React from "react";
import * as RadixDropdown from "@radix-ui/react-dropdown-menu";

export const DropdownMenu = RadixDropdown.Root;
export const DropdownMenuTrigger = RadixDropdown.Trigger;

export function DropdownMenuContent({
  children,
  align = "end",
}: {
  children: React.ReactNode;
  align?: "start" | "center" | "end";
}) {
  return (
    <RadixDropdown.Portal>
      <RadixDropdown.Content className="snl-menu-content" align={align} sideOffset={5}>
        {children}
      </RadixDropdown.Content>
    </RadixDropdown.Portal>
  );
}

export function DropdownMenuItem({
  children,
  danger = false,
  disabled = false,
  onSelect,
}: {
  children: React.ReactNode;
  danger?: boolean;
  disabled?: boolean;
  onSelect?: () => void;
}) {
  return (
    <RadixDropdown.Item
      className={`snl-menu-item ${danger ? "is-danger" : ""}`.trim()}
      disabled={disabled}
      onSelect={onSelect}
    >
      {children}
    </RadixDropdown.Item>
  );
}

export function DropdownMenuSeparator() {
  return <RadixDropdown.Separator className="snl-menu-separator" />;
}
