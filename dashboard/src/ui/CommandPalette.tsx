import React, { useEffect, useMemo, useState } from "react";
import * as RadixDialog from "@radix-ui/react-dialog";
import {
  Activity,
  Bell,
  Cpu,
  FlaskConical,
  Laptop,
  Search,
  ShieldAlert,
  Users,
} from "lucide-react";
import { Kbd } from "./Skeleton";

export type NavTab =
  | "overview"
  | "incidents"
  | "agents"
  | "model"
  | "alerts"
  | "simulation"
  | "team";

interface PaletteItem {
  id: string;
  label: string;
  group: string;
  tab: NavTab;
  icon: React.ReactNode;
}

const ITEMS: PaletteItem[] = [
  { id: "nav-overview", label: "Go to Overview", group: "Monitor", tab: "overview", icon: <Activity size={15} strokeWidth={1.5} /> },
  { id: "nav-incidents", label: "Go to Incidents", group: "Monitor", tab: "incidents", icon: <ShieldAlert size={15} strokeWidth={1.5} /> },
  { id: "nav-agents", label: "Go to Machines", group: "Monitor", tab: "agents", icon: <Laptop size={15} strokeWidth={1.5} /> },
  { id: "nav-model", label: "Go to Model metrics", group: "Detect", tab: "model", icon: <Cpu size={15} strokeWidth={1.5} /> },
  { id: "nav-alerts", label: "Go to Alert rules", group: "Detect", tab: "alerts", icon: <Bell size={15} strokeWidth={1.5} /> },
  { id: "nav-sim", label: "Open Attack simulation", group: "Respond", tab: "simulation", icon: <FlaskConical size={15} strokeWidth={1.5} /> },
  { id: "nav-team", label: "Go to Team & RBAC", group: "Admin", tab: "team", icon: <Users size={15} strokeWidth={1.5} /> },
];

export function CommandPalette({
  open,
  onOpenChange,
  onSelectTab,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSelectTab: (tab: NavTab) => void;
}) {
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onOpenChange]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return ITEMS;
    return ITEMS.filter(
      (i) => i.label.toLowerCase().includes(q) || i.group.toLowerCase().includes(q)
    );
  }, [query]);

  useEffect(() => {
    setCursor(0);
  }, [query, open]);

  const runSelection = (item: PaletteItem) => {
    onSelectTab(item.tab);
    onOpenChange(false);
    setQuery("");
  };

  return (
    <RadixDialog.Root open={open} onOpenChange={onOpenChange}>
      <RadixDialog.Portal>
        <RadixDialog.Overlay className="snl-overlay" />
        <RadixDialog.Content
          className="snl-cmd-dialog"
          aria-label="Command palette"
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setCursor((c) => (filtered.length ? (c + 1) % filtered.length : 0));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setCursor((c) => (filtered.length ? (c - 1 + filtered.length) % filtered.length : 0));
            } else if (e.key === "Enter" && filtered[cursor]) {
              e.preventDefault();
              runSelection(filtered[cursor]);
            }
          }}
        >
          <RadixDialog.Title className="sr-only">Command navigation</RadixDialog.Title>
          <div className="snl-cmd-input-row">
            <Search size={15} strokeWidth={1.5} className="snl-faint" />
            <input
              autoFocus
              className="snl-cmd-input"
              placeholder="Jump to page or action..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <Kbd>Esc</Kbd>
          </div>
          <div className="snl-cmd-list">
            {filtered.length === 0 ? (
              <div className="snl-empty-desc snl-cmd-item">No matching pages.</div>
            ) : (
              filtered.map((item, idx) => (
                <button
                  key={item.id}
                  type="button"
                  className={`snl-cmd-item ${idx === cursor ? "is-selected" : ""}`.trim()}
                  onClick={() => runSelection(item)}
                >
                  <span className="snl-row">
                    {item.icon}
                    <span>{item.label}</span>
                  </span>
                  <span className="snl-text-xs snl-faint">{item.group}</span>
                </button>
              ))
            )}
          </div>
        </RadixDialog.Content>
      </RadixDialog.Portal>
    </RadixDialog.Root>
  );
}
