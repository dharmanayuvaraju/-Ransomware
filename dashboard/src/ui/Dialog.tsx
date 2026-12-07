import React from "react";
import * as RadixDialog from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import { Button, IconButton } from "./Button";

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  children: React.ReactNode;
}) {
  return (
    <RadixDialog.Root open={open} onOpenChange={onOpenChange}>
      <RadixDialog.Portal>
        <RadixDialog.Overlay className="snl-overlay" />
        <RadixDialog.Content className="snl-dialog">
          <div className="snl-row-between">
            <div className="snl-stack-xs">
              <RadixDialog.Title className="snl-card-title">{title}</RadixDialog.Title>
              {description && (
                <RadixDialog.Description className="snl-text-xs snl-muted">
                  {description}
                </RadixDialog.Description>
              )}
            </div>
            <RadixDialog.Close asChild>
              <IconButton aria-label="Close dialog">
                <X size={16} strokeWidth={1.5} />
              </IconButton>
            </RadixDialog.Close>
          </div>
          {children}
        </RadixDialog.Content>
      </RadixDialog.Portal>
    </RadixDialog.Root>
  );
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = "Confirm",
  confirmVariant = "danger",
  loading = false,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel?: string;
  confirmVariant?: "primary" | "danger";
  loading?: boolean;
  onConfirm: () => Promise<void> | void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title={title} description={description}>
      <div className="snl-row-between">
        <span />
        <div className="snl-row">
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={loading}>
            Cancel
          </Button>
          <Button variant={confirmVariant} loading={loading} onClick={() => void onConfirm()}>
            {confirmLabel}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

export function Drawer({
  open,
  onOpenChange,
  header,
  footer,
  title,
  description,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  header?: React.ReactNode;
  footer?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <RadixDialog.Root open={open} onOpenChange={onOpenChange}>
      <RadixDialog.Portal>
        <RadixDialog.Overlay className="snl-overlay" />
        <RadixDialog.Content className="snl-drawer">
          <header className="snl-drawer-header">
            <div className="snl-drawer-top">
              <div className="snl-stack-xs">
                <RadixDialog.Title className="snl-card-title">{title}</RadixDialog.Title>
                {description && (
                  <RadixDialog.Description className="snl-text-xs snl-muted">
                    {description}
                  </RadixDialog.Description>
                )}
              </div>
              <RadixDialog.Close asChild>
                <IconButton aria-label="Close drawer">
                  <X size={16} strokeWidth={1.5} />
                </IconButton>
              </RadixDialog.Close>
            </div>
            {header}
          </header>
          <div className="snl-drawer-body">{children}</div>
          {footer && <footer className="snl-drawer-footer">{footer}</footer>}
        </RadixDialog.Content>
      </RadixDialog.Portal>
    </RadixDialog.Root>
  );
}
