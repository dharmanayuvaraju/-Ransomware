import React, { forwardRef, useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";

type ButtonVariant = "default" | "primary" | "ghost" | "danger";
type ButtonSize = "sm" | "md" | "lg";

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  ({ variant = "default", size = "md", loading = false, disabled, className = "", children, ...rest }, ref) => {
    const classes = [
      "snl-btn",
      variant !== "default" ? `snl-btn-${variant}` : "",
      size === "sm" ? "snl-btn-sm" : size === "lg" ? "snl-btn-lg" : "",
      loading ? "is-loading" : "",
      className,
    ]
      .filter(Boolean)
      .join(" ");

    return (
      <button
        ref={ref}
        className={classes}
        disabled={disabled || loading}
        aria-busy={loading || undefined}
        {...rest}
      >
        <span className="snl-btn-content">{children}</span>
        {loading && <span className="snl-btn-spinner" aria-hidden="true" />}
      </button>
    );
  }
);
Button.displayName = "Button";

export interface IconButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  "aria-label": string;
  size?: "sm" | "md";
  variant?: "default" | "ghost" | "danger";
}

export const IconButton = forwardRef<HTMLButtonElement, IconButtonProps>(
  ({ size = "md", variant = "ghost", className = "", children, ...rest }, ref) => {
    const classes = [
      "snl-btn",
      size === "sm" ? "snl-btn-icon-sm" : "snl-btn-icon",
      variant !== "default" ? `snl-btn-${variant}` : "",
      className,
    ]
      .filter(Boolean)
      .join(" ");

    return (
      <button ref={ref} type="button" className={classes} {...rest}>
        {children}
      </button>
    );
  }
);
IconButton.displayName = "IconButton";

export function CopyButton({
  value,
  label = "Copy value",
  size = "sm",
  onCopied,
}: {
  value: string;
  label?: string;
  size?: "sm" | "md";
  onCopied?: () => void;
}) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const t = window.setTimeout(() => setCopied(false), 800);
    return () => window.clearTimeout(t);
  }, [copied]);

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      onCopied?.();
    } catch {
      // Clipboard may be restricted in headless contexts
      setCopied(true);
    }
  };

  return (
    <IconButton
      size={size}
      variant="ghost"
      aria-label={copied ? "Copied" : label}
      onClick={handleCopy}
    >
      {copied ? <Check size={13} strokeWidth={2} /> : <Copy size={13} strokeWidth={1.5} />}
    </IconButton>
  );
}
